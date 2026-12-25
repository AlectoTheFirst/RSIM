//! Retain signed outcomes separately from the encrypted audit journal.
//! One durable outcome may precede its journal event during a power loss.
pub mod anchor;
use super::{
    Checkpoint, Controller, Fault, Journal, ORDER, Outcome, Result, Step, VerifiedRelease,
    Witnesses,
};
use crate::{
    audit::JournalConfig,
    custody::{Mount, Provider},
};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
};

type Digest = [u8; 32];

impl Outcome {
    /// The caller pins the step and predecessor and verifies the returned
    /// signature against the key for that step.
    pub fn from_response(step: Step, previous: Digest, bytes: &[u8]) -> Result<Self> {
        let checks = step.required();
        let end = 8 + checks.len() * 32;
        if bytes.len() != end + 64 {
            return Err(Fault::Integrity);
        }
        let outcome = Self {
            step,
            previous,
            observed: u64::from_be_bytes(bytes[..8].try_into().map_err(invalid)?),
            evidence: checks
                .iter()
                .zip(bytes[8..end].chunks_exact(32))
                .map(|(check, b)| Ok((*check, b.try_into().map_err(invalid)?)))
                .collect::<Result<_>>()?,
            signature: bytes[end..].try_into().map_err(invalid)?,
        };
        outcome.message()?;
        Ok(outcome)
    }

    pub fn response(&self) -> Result<Vec<u8>> {
        self.message()?;
        let mut bytes = self.observed.to_be_bytes().to_vec();
        for (_, value) in &self.evidence {
            bytes.extend(value);
        }
        bytes.extend(self.signature);
        Ok(bytes)
    }
}

fn invalid<T>(_: T) -> Fault {
    Fault::Integrity
}
fn lost<T>(_: T) -> Fault {
    Fault::Audit
}

/// These records never contain an emergency credential or password.
#[derive(Clone, Copy)]
pub enum Artifact {
    Audit,
    Admission,
    Reset,
    Batch,
    Binding,
    Permanent,
    Activation,
    Live,
}

impl Artifact {
    fn name(self) -> &'static str {
        match self {
            Self::Audit => "authority-audit",
            Self::Admission => "admission",
            Self::Reset => "reset",
            Self::Batch => "batch",
            Self::Binding => "binding",
            Self::Permanent => "permanent",
            Self::Activation => "activation",
            Self::Live => "live",
        }
    }
}

pub enum Restart {
    Initialize,
    Continue(Checkpoint, Digest),
    Reconcile(Option<(Checkpoint, Digest)>),
}

impl Restart {
    fn check(&self, current: Checkpoint, input: Digest, history: &[Outcome]) -> Result<()> {
        let n = usize::try_from(current.position).map_err(invalid)?;
        match *self {
            Self::Initialize if n == 0 && history.is_empty() => Ok(()),
            Self::Continue(cp, previous)
                if current == cp && input == previous && history.len() == n =>
            {
                Ok(())
            }
            Self::Reconcile(Some((cp, previous))) if current == cp && input == previous => Ok(()),
            Self::Reconcile(Some((cp, previous)))
                if cp.position.checked_add(1) == Some(current.position)
                    && history.len() == n
                    && history.last().is_some_and(|o| o.previous == previous) =>
            {
                Ok(())
            }
            Self::Reconcile(None) => Ok(()),
            _ => Err(Fault::Audit),
        }
    }
}

pub struct Retained {
    dir: File,
    context: Digest,
}

impl Retained {
    pub fn open(mount: Mount, context: Digest) -> Result<Self> {
        let dir = mount.directory().map_err(lost)?;
        if context == [0; 32] || dir.metadata().map_err(lost)?.mode() & 0o7777 != 0o700 {
            return Err(Fault::Forbidden);
        }
        dir.try_lock().map_err(lost)?;
        Ok(Self { dir, context })
    }

    fn file(&self, name: &str, create: bool) -> Result<Option<File>> {
        let (flags, mode) = if create {
            (OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY, Mode::RUSR)
        } else {
            (OFlags::RDONLY, Mode::empty())
        };
        let fd = match openat2(
            &self.dir,
            name,
            flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            mode,
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV | ResolveFlags::BENEATH,
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(_) => return Err(Fault::Audit),
        };
        let file = File::from(fd);
        let meta = file.metadata().map_err(lost)?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o400
            || meta.nlink() != 1
        {
            return Err(Fault::Forbidden);
        }
        Ok(Some(file))
    }

    fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let Some(file) = self.file(name, false)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes).map_err(lost)?;
        if !(1..=4096).contains(&bytes.len()) {
            return Err(Fault::Integrity);
        }
        Ok(Some(bytes))
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        if !(1..=4096).contains(&data.len()) {
            return Err(Fault::Integrity);
        }
        let mut file = self.file(name, true)?.ok_or(Fault::Audit)?;
        file.write_all(data).map_err(lost)?;
        file.sync_all().map_err(lost)?;
        self.dir.sync_all().map_err(lost)
    }

    pub fn retain(&self, kind: Artifact, data: &[u8]) -> Result<()> {
        self.put(kind.name(), data)
    }

    pub fn retained(&self, kind: Artifact) -> Result<Option<Vec<u8>>> {
        self.get(kind.name())
    }

    /// The independent custodian supplies the last trusted checkpoint on
    /// restart. Only the initial invocation may create a new journal.
    pub fn journal<'p>(
        &self,
        config: JournalConfig,
        provider: &'p dyn Provider,
        trusted: Option<Checkpoint>,
    ) -> Result<Journal<'p>> {
        let meta = self.dir.metadata().map_err(lost)?;
        if (config.mount.device, config.mount.inode) == (meta.dev(), meta.ino())
            || config.database_device == meta.dev()
        {
            return Err(Fault::Forbidden);
        }
        if let Some(trusted) = trusted {
            let header = self.get("header")?.ok_or(Fault::Audit)?;
            let wrapped = header
                .strip_prefix(&self.context[..])
                .ok_or(Fault::Forbidden)?;
            let journal =
                Journal::open(config, provider, wrapped.to_vec(), trusted).map_err(lost)?;
            if !(trusted.position..=trusted.position.saturating_add(1))
                .contains(&journal.checkpoint().position)
            {
                return Err(Fault::Audit);
            }
            return Ok(journal);
        }
        if self.get("header")?.is_some() {
            return Err(Fault::Forbidden);
        }
        let journal = Journal::create(config, provider).map_err(lost)?;
        self.put(
            "header",
            &[self.context.as_slice(), journal.wrapped_key()].concat(),
        )?;
        self.save(journal.checkpoint())?;
        Ok(journal)
    }

    fn save(&self, checkpoint: Checkpoint) -> Result<()> {
        let name = format!("checkpoint-{}", checkpoint.position);
        if let Some(digest) = self.get(&name)? {
            if digest != checkpoint.digest {
                return Err(Fault::Audit);
            }
            return Ok(());
        }
        self.put(&name, &checkpoint.digest)
    }

    pub fn resume<'a, 'p>(
        &self,
        journal: &'a mut Journal<'p>,
        approval: &VerifiedRelease<'_>,
        witnesses: Witnesses,
        now: u64,
    ) -> Result<Controller<'a, 'p>> {
        self.restart(journal, approval, witnesses, now, Restart::Reconcile(None))
    }

    /// The caller obtains the station checkpoint and input together under a
    /// fresh challenge before opening the journal.
    pub fn restart<'a, 'p>(
        &self,
        journal: &'a mut Journal<'p>,
        approval: &VerifiedRelease<'_>,
        witnesses: Witnesses,
        now: u64,
        mode: Restart,
    ) -> Result<Controller<'a, 'p>> {
        let n = usize::try_from(journal.checkpoint().position).map_err(invalid)?;
        let mut history = Vec::new();
        for (i, &step) in ORDER.iter().enumerate() {
            let Some(frame) = self.get(&format!("outcome-{}", i + 1))? else {
                continue;
            };
            if history.len() != i || frame.len() <= 32 || i > n {
                return Err(Fault::Audit);
            }
            history.push(Outcome::from_response(
                step,
                frame[..32].try_into().map_err(invalid)?,
                &frame[32..],
            )?);
        }
        if history.len() < n {
            return Err(Fault::Audit);
        }
        let mut controller = Controller::restore(journal, approval, witnesses, &history[..n], now)?;
        mode.check(controller.checkpoint(), controller.input(), &history)?;
        self.save(controller.checkpoint())?;
        if let Some(pending) = history.get(n) {
            self.save(controller.advance(pending, now)?)?;
        }
        controller.last_time = now;
        Ok(controller)
    }

    pub fn commit(
        &self,
        controller: &mut Controller<'_, '_>,
        outcome: &Outcome,
        now: u64,
    ) -> Result<Checkpoint> {
        controller.validate(outcome, now)?;
        self.put(
            &format!("outcome-{}", outcome.step as u8),
            &[outcome.previous.as_slice(), &outcome.response()?].concat(),
        )?;
        let checkpoint = controller.advance(outcome, now)?;
        self.save(checkpoint)?;
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        audit::Namespace,
        custody::{
            self, Approval, ApprovalPolicy, Custodian, FileProvider, Inventory, KeyMaterial,
            KeyRef, Purpose, Recipient, RecoveryOperation, ReleaseRequest, Status,
        },
        security::{Digest as Hash, InstallationId, InstanceId, OperationId},
    };
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn restart_reconciles_one_synced_outcome_against_the_audit_journal() {
        let keys = tempfile::tempdir().unwrap();
        let log = tempfile::tempdir().unwrap();
        let evidence = tempfile::tempdir().unwrap();
        let keys = custody::fixture_mount(keys.path().into());
        let signed = || Ed25519KeyPair::generate().unwrap();
        let public =
            |key: &Ed25519KeyPair| -> Digest { key.public_key().as_ref().try_into().unwrap() };
        let operator = signed();
        let sign = |bytes: &[u8]| operator.sign(bytes).as_ref().try_into().unwrap();
        let custodian = Custodian {
            id: InstanceId([1; 16]),
            verification_key: public(&operator),
        };
        let key = KeyRef {
            installation: InstallationId([2; 16]),
            recipient: InstanceId([3; 16]),
            purpose: Purpose::Audit,
            id: [4; 32],
            version: 1,
        };
        let recipient = Recipient::new(
            KeyRef {
                purpose: Purpose::Recovery,
                id: [6; 32],
                ..key
            },
            [29; 32],
        )
        .unwrap();
        let pin = keys
            .provision(key, recipient, custodian, |e| {
                Ok(sign(&e.receipt_message()))
            })
            .unwrap();
        let mut inventory = Inventory::new(key.installation);
        inventory.register(pin, Status::Active).unwrap();
        let provider = FileProvider::open(keys, inventory).unwrap();
        let release = ReleaseRequest {
            installation: key.installation,
            set: Hash([5; 32]),
            operation: OperationId([7; 16]),
            purpose: RecoveryOperation::Drill,
            destination: key.recipient,
            nonce: [8; 32],
            expires_at: 300,
        };
        let records = [recipient
            .escrow(
                KeyRef {
                    purpose: Purpose::Backup,
                    id: [9; 32],
                    ..key
                },
                &KeyMaterial::generate().unwrap(),
            )
            .unwrap()];
        let approval = VerifiedRelease::verify(
            &ApprovalPolicy::Owner(custodian),
            release,
            &records,
            &[Approval {
                signer: custodian.id,
                signature: sign(&release.message(&records).unwrap()),
            }],
            100,
        )
        .unwrap();
        let cfg = JournalConfig {
            mount: custody::fixture_mount(log.path().into()),
            database_device: 0,
            key,
            epoch: 2,
            namespace: Namespace::Drill(release.operation.0),
            capacity: 8,
        };
        let witnesses = Witnesses {
            infrastructure: public(&operator),
            custody: public(&signed()),
            operator: public(&signed()),
            verifier: public(&signed()),
        };
        let mount = custody::fixture_mount(evidence.path().into());
        let retained = Retained::open(mount.clone(), [10; 32]).unwrap();
        let mut journal = retained.journal(cfg.clone(), &provider, None).unwrap();
        let first = journal.checkpoint();
        let session = retained
            .resume(&mut journal, &approval, witnesses, 100)
            .unwrap();
        let mut event = Outcome {
            step: Step::Isolate,
            previous: session.input(),
            observed: 101,
            signature: [0; 64],
            evidence: Step::Isolate
                .required()
                .iter()
                .map(|&check| (check, [check as u8; 32]))
                .collect(),
        };
        event.signature = sign(&event.message().unwrap());
        let wire = event.response().unwrap();
        assert!(
            Outcome::from_response(event.step, event.previous, &wire[..wire.len() - 1]).is_err()
        );
        let frame = [event.previous.as_slice(), &wire].concat();
        retained.put("outcome-1", &frame).unwrap();
        assert!(retained.put("outcome-1", &frame).is_err());
        drop(journal);
        drop(retained);
        let other = Retained::open(mount.clone(), [11; 32]).unwrap();
        assert!(other.journal(cfg.clone(), &provider, Some(first)).is_err());
        drop(other);
        let retained = Retained::open(mount, [10; 32]).unwrap();
        let mut journal = retained
            .journal(cfg.clone(), &provider, Some(first))
            .unwrap();
        let mut session = retained
            .resume(&mut journal, &approval, witnesses, 102)
            .unwrap();
        assert_eq!(session.next_step(), Some(Step::Authenticate));
        assert_eq!(session.checkpoint().position, 1);
        assert!(retained.commit(&mut session, &event, 103).is_err());
        let latest = session.checkpoint();
        drop(journal);
        let mut journal = retained.journal(cfg, &provider, Some(latest)).unwrap();
        let session = retained
            .resume(&mut journal, &approval, witnesses, 104)
            .unwrap();
        assert_eq!(session.checkpoint().position, 1);
        assert_eq!(session.next_step(), Some(Step::Authenticate));
    }
}
