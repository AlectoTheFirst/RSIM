//! The emergency log and each isolated recovery have separate files and keys.
//! The operator keeps the wrapped key and the last checkpoint under independent custody.
use super::delivery::{hash, id, uint};
use super::*;
use crate::custody::{Binding, KeyMaterial, KeyRef, Mount, Provider, Purpose};
use aws_lc_rs::digest::{SHA256, digest};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use rustix::fs::{FallocateFlags, Mode, OFlags, ResolveFlags, fallocate, openat2};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{FileExt, MetadataExt};
use zeroize::Zeroizing;

const SLOT: usize = 320;
const BODY: usize = SLOT - 24 - 16;
fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}
fn sha(data: &[u8]) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes.copy_from_slice(digest(&SHA256, data).as_ref());
    bytes
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    Emergency,
    Recovery([u8; 16]),
    Drill([u8; 16]),
}
impl Namespace {
    fn parts(self) -> (u8, [u8; 16]) {
        match self {
            Self::Emergency => (1, [0; 16]),
            Self::Recovery(id) => (2, id),
            Self::Drill(id) => (3, id),
        }
    }
}

#[derive(Clone)]
pub struct JournalConfig {
    pub mount: Mount,
    pub database_device: u64,
    pub key: KeyRef,
    pub epoch: u64,
    pub namespace: Namespace,
    pub capacity: u32,
}

impl JournalConfig {
    fn header(&self) -> Result<Vec<u8>> {
        let (kind, namespace) = self.namespace.parts();
        if self.key.purpose != Purpose::Audit
            || self.mount.device == self.database_device
            || self.capacity < 2
            || self.epoch == 0
            || (kind != 1 && namespace == [0; 16])
        {
            return Err(Error::Invalid);
        }
        let mut bytes = vec![0x88, 0x18, 34, 2];
        id(&mut bytes, &self.key.installation.0);
        uint(&mut bytes, u64::from(kind));
        id(&mut bytes, &namespace);
        uint(&mut bytes, self.epoch);
        uint(&mut bytes, u64::from(self.capacity));
        hash(&mut bytes, &self.key.id);
        Ok(bytes)
    }

    fn binding(&self) -> Result<Binding> {
        Ok(Binding {
            object: sha(&self.header()?),
            version: self.key.version,
        })
    }

    fn file(&self, create: bool) -> Result<File> {
        let dir = self.mount.directory().map_err(unavailable)?;
        let (kind, ns) = self.namespace.parts();
        let name = format!("audit-{kind}-{:032x}", u128::from_be_bytes(ns));
        let mut flags = OFlags::RDWR | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let mode = if create {
            flags |= OFlags::EXCL | OFlags::CREATE;
            Mode::RUSR | Mode::WUSR
        } else {
            Mode::empty()
        };
        let file = File::from(
            openat2(
                &dir,
                name,
                flags,
                mode,
                ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV | ResolveFlags::BENEATH,
            )
            .map_err(unavailable)?,
        );
        let meta = file.metadata().map_err(unavailable)?;
        if !meta.is_file()
            || meta.uid() != self.mount.owner
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
            || meta.dev() != self.mount.device
        {
            return Err(Error::Integrity);
        }
        if create {
            fallocate(
                &file,
                FallocateFlags::KEEP_SIZE,
                0,
                u64::from(self.capacity) * SLOT as u64,
            )
            .map_err(unavailable)?;
            file.sync_all().map_err(unavailable)?;
            dir.sync_all().map_err(unavailable)?;
        }
        Ok(file)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Denial = 1,
    Intent = 2,
    Completed = 3,
    Interrupted = 4,
    Unknown = 5,
    Verification = 6,
}

pub struct OfflineEvent {
    pub operation: OperationId,
    pub actor: ActorId,
    pub resource: Digest,
    pub phase: Phase,
    pub action: u16,
    pub permission: u16,
    pub reason: u16,
    pub time_us: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub position: u64,
    pub digest: [u8; 32],
}

struct Entry {
    pending: bool,
    context: [u8; 32],
    commitment: [u8; 32],
    check: Checkpoint,
}

pub struct Journal<'a> {
    config: JournalConfig,
    file: File,
    provider: &'a dyn Provider,
    wrapped: Vec<u8>,
    entries: BTreeMap<[u8; 16], Entry>,
    pending: u64,
    head: Checkpoint,
    confirmed: Checkpoint,
    healthy: bool,
}

impl<'a> Journal<'a> {
    pub fn create(config: JournalConfig, provider: &'a dyn Provider) -> Result<Self> {
        let binding = config.binding()?;
        let key = KeyMaterial::generate().map_err(unavailable)?;
        let wrapped = provider
            .wrap(config.key, binding, &key)
            .map_err(unavailable)?;
        let file = config.file(true)?;
        file.try_lock().map_err(unavailable)?;
        let head = Checkpoint {
            position: 0,
            digest: sha(&wrapped),
        };
        Ok(Self {
            config,
            file,
            provider,
            wrapped,
            entries: BTreeMap::new(),
            pending: 0,
            head,
            confirmed: head,
            healthy: true,
        })
    }

    pub fn config(&self) -> &JournalConfig {
        &self.config
    }

    pub fn wrapped_key(&self) -> &[u8] {
        &self.wrapped
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.head
    }
    pub fn pending(&self) -> impl Iterator<Item = OperationId> + '_ {
        self.entries
            .iter()
            .filter(|(_, e)| e.pending)
            .map(|(op, _)| OperationId(*op))
    }

    fn key(&self) -> Result<KeyMaterial> {
        self.provider
            .unwrap(self.config.key, self.config.binding()?, &self.wrapped)
            .map_err(unavailable)
    }

    pub fn open(
        config: JournalConfig,
        provider: &'a dyn Provider,
        wrapped: Vec<u8>,
        trusted: Checkpoint,
    ) -> Result<Self> {
        config.header()?;
        let file = config.file(false)?;
        file.try_lock().map_err(unavailable)?;
        let size = file.metadata().map_err(unavailable)?.len();
        if !size.is_multiple_of(SLOT as u64) || size / SLOT as u64 > u64::from(config.capacity) {
            return Err(Error::Integrity);
        }
        let head = Checkpoint {
            position: 0,
            digest: sha(&wrapped),
        };
        let mut j = Self {
            config,
            file,
            provider,
            wrapped,
            entries: BTreeMap::new(),
            pending: 0,
            head,
            confirmed: head,
            healthy: false,
        };
        j.key()?;
        let mut matched = head == trusted;
        while j.head.position < size / SLOT as u64 {
            let (record, next) = j.read(j.head)?;
            let prefix = j.prefix(j.head)?;
            // The authenticated suffix starts with the event ID, operation ID and phase.
            let payload = record
                .bytes
                .get(prefix.len() + 17..)
                .ok_or(Error::Integrity)?;
            if payload.len() < 52 || payload[0] != 0x50 || payload[18..20] != [0x58, 32] {
                return Err(Error::Integrity);
            }
            let op = payload[1..17].try_into().map_err(unavailable)?;
            let context = payload[20..52].try_into().map_err(|_| Error::Integrity)?;
            let phase = match payload[17] {
                1 => Phase::Denial,
                2 => Phase::Intent,
                3 => Phase::Completed,
                4 => Phase::Interrupted,
                5 => Phase::Unknown,
                6 => Phase::Verification,
                _ => return Err(Error::Integrity),
            };
            j.validate_phase(op, phase, context)?;
            j.index(op, phase == Phase::Intent, context, sha(payload), next);
            matched |= next == trusted;
        }
        if !matched || j.head.position + j.pending > u64::from(j.config.capacity) {
            return Err(Error::Integrity);
        }
        j.file.sync_all().map_err(unavailable)?;
        j.healthy = true;
        Ok(j)
    }

    fn check(&self) -> Result<()> {
        if !self.healthy {
            return Err(Error::Unavailable);
        }
        self.provider
            .validate(self.config.key)
            .map_err(unavailable)?;
        let live = self.config.file(false)?.metadata().map_err(unavailable)?;
        if live.ino() != self.file.metadata().map_err(unavailable)?.ino()
            || live.len() != self.head.position * SLOT as u64
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    fn prefix(&self, parent: Checkpoint) -> Result<Vec<u8>> {
        let mut bytes = vec![0x8f, 0x18, 33, 2];
        bytes.extend(self.config.header()?);
        uint(&mut bytes, parent.position + 1);
        hash(&mut bytes, &parent.digest);
        Ok(bytes)
    }

    fn read(&self, parent: Checkpoint) -> Result<(Record, Checkpoint)> {
        let mut frame = [0; SLOT];
        self.file
            .read_exact_at(&mut frame, parent.position * SLOT as u64)
            .map_err(unavailable)?;
        let nonce: [u8; 24] = frame[..24].try_into().map_err(unavailable)?;
        let prefix = self.prefix(parent)?;
        let plain = Zeroizing::new(
            self.key()?
                .with_bytes(|k| {
                    XChaCha20Poly1305::new(k.into()).decrypt(
                        &nonce.into(),
                        Payload {
                            msg: &frame[24..],
                            aad: &prefix,
                        },
                    )
                })
                .map_err(|_| Error::Integrity)?,
        );
        let len = usize::from(u16::from_be_bytes([plain[0], plain[1]]));
        let bytes = plain.get(2..2 + len).ok_or(Error::Integrity)?;
        if !bytes.starts_with(&prefix) {
            return Err(Error::Integrity);
        }
        Ok((
            Record {
                bytes: bytes.to_vec(),
            },
            Checkpoint {
                position: parent.position + 1,
                digest: sha(&frame),
            },
        ))
    }

    fn validate_phase(&self, op: [u8; 16], phase: Phase, context: [u8; 32]) -> Result<()> {
        let completes = matches!(
            phase,
            Phase::Completed | Phase::Interrupted | Phase::Unknown
        );
        let existing = self.entries.get(&op);
        if existing.is_some_and(|entry| !entry.pending || entry.context != context)
            || existing.is_some() != completes
        {
            return Err(Error::Integrity);
        }
        let needed = self.head.position + self.pending + 1 + u64::from(phase == Phase::Intent)
            - u64::from(completes);
        if needed > u64::from(self.config.capacity) {
            return Err(Error::Exhausted);
        }
        Ok(())
    }

    fn index(
        &mut self,
        op: [u8; 16],
        pending: bool,
        context: [u8; 32],
        commitment: [u8; 32],
        check: Checkpoint,
    ) {
        if self
            .entries
            .insert(
                op,
                Entry {
                    pending,
                    context,
                    commitment,
                    check,
                },
            )
            .is_some_and(|p| p.pending)
        {
            self.pending -= 1;
        }
        self.pending += u64::from(pending);
        self.head = check;
    }

    fn encode_event(event: &OfflineEvent) -> (Vec<u8>, [u8; 32]) {
        let mut payload = Vec::new();
        id(&mut payload, &event.operation.0);
        uint(&mut payload, event.phase as u64);
        let mut target = Vec::new();
        id(&mut target, &event.actor.0);
        hash(&mut target, &event.resource.0);
        uint(&mut target, u64::from(event.action));
        uint(&mut target, u64::from(event.permission));
        let context = sha(&target);
        hash(&mut payload, &context);
        payload.extend(target);
        uint(&mut payload, u64::from(event.reason));
        uint(&mut payload, event.time_us);
        (payload, context)
    }

    /// Check existing evidence without appending a missing event during replay.
    pub(crate) fn recorded(&self, event: &OfflineEvent, position: u64) -> Result<()> {
        self.check()?;
        let (payload, _) = Self::encode_event(event);
        let entry = self
            .entries
            .get(&event.operation.0)
            .ok_or(Error::Integrity)?;
        if entry.check.position != position || entry.commitment != sha(&payload) || entry.pending {
            return Err(Error::Integrity);
        }
        Ok(())
    }

    pub fn append(&mut self, event: &OfflineEvent) -> Result<Checkpoint> {
        self.check()?;
        if event.operation.0 == [0; 16]
            || event.time_us == 0
            || event.action == 0
            || (self.config.namespace == Namespace::Emergency && event.phase == Phase::Verification)
        {
            return Err(Error::Invalid);
        }
        let (payload, context) = Self::encode_event(event);
        let commitment = sha(&payload);
        let intent = event.phase == Phase::Intent;
        let existing = self.entries.get(&event.operation.0);
        if let Some(entry) = existing
            && entry.commitment == commitment
        {
            return Ok(entry.check);
        }
        self.validate_phase(event.operation.0, event.phase, context)?;
        let prefix = self.prefix(self.head)?;
        let mut bytes = prefix.clone();
        id(&mut bytes, &random()?);
        bytes.extend_from_slice(&payload);
        if bytes.len() > BODY - 2 {
            return Err(Error::Invalid);
        }
        let mut plain = Zeroizing::new([0; BODY]);
        plain[..2].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
        plain[2..2 + bytes.len()].copy_from_slice(&bytes);
        let nonce = random::<24>()?;
        let mut frame = nonce.to_vec();
        frame.extend(
            self.key()?
                .with_bytes(|k| {
                    XChaCha20Poly1305::new(k.into()).encrypt(
                        &nonce.into(),
                        Payload {
                            msg: &plain[..],
                            aad: &prefix,
                        },
                    )
                })
                .map_err(|_| Error::Unavailable)?,
        );
        self.healthy = false;
        self.file.write_all(&frame).map_err(unavailable)?;
        self.file.sync_all().map_err(unavailable)?;
        let check = Checkpoint {
            position: self.head.position + 1,
            digest: sha(&frame),
        };
        self.index(event.operation.0, intent, context, commitment, check);
        self.healthy = true;
        Ok(check)
    }

    /// Replay from the beginning after a restart. No production cursor is touched.
    pub async fn replay<S: Receiver>(
        &mut self,
        delivery: &mut Delivery<S>,
        limit: u16,
    ) -> Result<u64> {
        self.check()?;
        if delivery.site != self.config.key.installation || !(1..=256).contains(&limit) {
            return Err(Error::Invalid);
        }
        for _ in 0..limit {
            if self.confirmed == self.head {
                break;
            }
            let (record, next) = self.read(self.confirmed)?;
            delivery.send(&record).await?;
            self.confirmed = next;
        }
        Ok(self.confirmed.position)
    }
}
