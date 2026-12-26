use super::*;
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;

const JOURNAL: &[u8] = b"rsim.authority.journal.v2\0";

pub(super) struct Disk {
    mount: Mount,
    provider: FileProvider,
    key: KeyRef,
    pub public: [u8; 32],
    pub namespace: Namespace,
    pub position: Position,
    journal: File,
    seals: File,
    length: u64,
    synced: bool,
}

fn file(mount: &Mount, dir: &File, namespace: Namespace, seal: bool, create: bool) -> Result<File> {
    let mut name = match namespace {
        Namespace::Live => "continuity".into(),
        Namespace::Recovery(id) => format!("drill-{:032x}", u128::from_be_bytes(id)),
    };
    if seal {
        name.push_str(".seals");
    }
    let mut flags = OFlags::RDWR | OFlags::APPEND | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let mode = if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
        Mode::RUSR | Mode::WUSR
    } else {
        Mode::empty()
    };
    let f = File::from(
        openat2(
            dir,
            name,
            flags,
            mode,
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV | ResolveFlags::BENEATH,
        )
        .map_err(io)?,
    );
    let meta = f.metadata().map_err(io)?;
    if !meta.is_file()
        || meta.uid() != mount.owner
        || meta.dev() != mount.device
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
    {
        return Err(Fault::Authority);
    }
    Ok(f)
}

impl Disk {
    pub fn access(
        mount: Mount,
        provider: FileProvider,
        key: KeyRef,
        namespace: Namespace,
        create: bool,
    ) -> Result<Self> {
        if key.purpose != Purpose::AuthoritySignature || namespace == Namespace::Recovery([0; 16]) {
            return Err(Fault::Forbidden);
        }
        let public = provider.verification_key(key).map_err(io)?;
        let dir = mount.directory().map_err(io)?;
        let journal = file(&mount, &dir, namespace, false, create)?;
        journal.try_lock().map_err(io)?;
        let seals = file(&mount, &dir, namespace, true, create)?;
        if create {
            dir.sync_all().map_err(io)?;
        }
        Ok(Self {
            mount,
            provider,
            key,
            public,
            namespace,
            position: Position {
                revision: 0,
                digest: Digest([0; 32]),
            },
            journal,
            seals,
            length: 0,
            synced: create,
        })
    }

    pub fn check(&self) -> Result<()> {
        if !self.synced {
            return Err(Fault::Authority);
        }
        let dir = self.mount.directory().map_err(io)?;
        for (f, seal, len) in [
            (&self.journal, false, self.length),
            (
                &self.seals,
                true,
                self.position
                    .revision
                    .checked_mul(32)
                    .ok_or(Fault::Integrity)?,
            ),
        ] {
            let current = file(&self.mount, &dir, self.namespace, seal, false)?;
            let meta = f.metadata().map_err(io)?;
            if meta.ino() != current.metadata().map_err(io)?.ino() || meta.len() != len {
                return Err(Fault::Integrity);
            }
        }
        Ok(())
    }

    pub fn sign(&self, domain: &[u8], mut body: Vec<u8>) -> Result<Vec<u8>> {
        let message = [domain, &body].concat();
        let sig = self.provider.sign(self.key, &message).map_err(io)?;
        body.extend(sig);
        Ok(body)
    }

    fn header(&self, event: Event) -> Encode {
        let mut out = Encode::default();
        out.record(42, 5);
        out.namespace(self.namespace);
        out.position(self.position);
        out.uint(event as u64);
        out
    }

    pub fn append(
        &mut self,
        head: AuthorityTuple,
        event: Event,
        transition: Option<Transition>,
    ) -> Result<()> {
        self.check()?;
        let mut out = self.header(event);
        match transition {
            Some(t) => out.transition(t),
            None => out.tuple(head),
        }
        let signed = self.sign(JOURNAL, out.0)?;
        let digest = hash(&signed);
        let revision = self
            .position
            .revision
            .checked_add(1)
            .ok_or(Fault::Integrity)?;
        let length = self
            .length
            .checked_add(4 + signed.len() as u64)
            .ok_or(Fault::Integrity)?;
        // A partial sync leaves the process blocked until replay. The seal
        // also detects truncation exactly on a journal frame boundary.
        self.synced = false;
        write_frame(&mut self.journal, &signed)?;
        self.journal.sync_all().map_err(io)?;
        self.seals.write_all(&digest.0).map_err(io)?;
        self.seals.sync_all().map_err(io)?;
        self.position = Position { revision, digest };
        self.length = length;
        self.synced = true;
        self.check()
    }

    pub fn replay(&mut self) -> Result<Log> {
        let mut journal = BufReader::new(&self.journal);
        let mut seals = BufReader::new(&self.seals);
        let mut log: Option<Log> = None;
        while let Some(bytes) = read_frame(&mut journal)? {
            let digest = hash(&bytes);
            let mut seal = [0; 32];
            seals.read_exact(&mut seal).map_err(|_| Fault::Integrity)?;
            if seal != digest.0 {
                return Err(Fault::Integrity);
            }
            let mut input = Decode(verify_signed(&self.public, JOURNAL, &bytes)?);
            input.record(42, 5)?;
            if input.bytes::<16>()? != self.namespace.id() || input.position()? != self.position {
                return Err(Fault::Integrity);
            }
            let event = input.uint()?;
            if let Some(state) = log.as_mut() {
                let event = match event {
                    1 => Event::Prepare,
                    2 => Event::Finalize,
                    3 => Event::Cancel,
                    4 => Event::Emergency,
                    _ => return Err(Fault::Integrity),
                };
                let t = input.transition()?;
                state.validate(self.namespace, event, t)?;
                state.apply(event, t);
            } else {
                let initial = input.tuple()?;
                if event != 0 || initial.installation != self.key.installation {
                    return Err(Fault::Integrity);
                }
                self.namespace.validate(initial)?;
                log = Some(Log::new(initial));
            }
            input.end()?;
            self.position = Position {
                revision: self
                    .position
                    .revision
                    .checked_add(1)
                    .ok_or(Fault::Integrity)?,
                digest,
            };
            self.length = self
                .length
                .checked_add(4 + bytes.len() as u64)
                .ok_or(Fault::Integrity)?;
        }
        let log = log.ok_or(Fault::Integrity)?;
        self.synced = true;
        self.check()?;
        Ok(log)
    }
}
