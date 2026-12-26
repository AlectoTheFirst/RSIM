//! Deterministic CBOR. Only unsigned integers, byte strings and fixed arrays
//! occur on the wire. All sizes and field counts come from the schema.

use super::*;

pub(super) const MAX_FRAME: usize = 2048;

#[derive(Default)]
pub(super) struct Encode(pub Vec<u8>);

impl Encode {
    pub fn record(&mut self, kind: u8, fields: u8) {
        self.0.extend([0x82 + fields, 24, kind, 2]);
    }

    pub fn uint(&mut self, n: u64) {
        let bytes = n.to_be_bytes();
        let size = match n {
            0..=23 => return self.0.push(n as u8),
            24..=255 => 0,
            256..=65535 => 1,
            65536..=4294967295 => 2,
            _ => 3,
        };
        self.0.push(24 + size);
        self.0.extend(&bytes[8 - (1 << size)..]);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        match bytes.len() {
            16 => self.0.push(0x50),
            32 | 64 => self.0.extend([0x58, bytes.len() as u8]),
            _ => unreachable!("fixed identifier width"),
        }
        self.0.extend(bytes);
    }

    pub fn namespace(&mut self, namespace: Namespace) {
        self.bytes(&namespace.id());
    }

    pub fn position(&mut self, p: Position) {
        self.uint(p.revision);
        self.bytes(&p.digest.0);
    }

    pub fn tuple(&mut self, t: AuthorityTuple) {
        self.record(40, 15);
        self.bytes(&t.installation.0);
        self.bytes(&t.primary.0);
        self.bytes(&t.writer.0);
        self.uint(t.recovery_epoch);
        self.uint(t.writer_epoch);
        self.uint(match t.state {
            State::Uninitialized => 0,
            State::Enrolling => 1,
            State::Empty => 2,
            State::Serving => 3,
            State::Blocked => 4,
            State::Recovery => 5,
        });
        self.uint(t.enrollment_closed.into());
        self.position(t.authorization);
        self.position(t.publication);
        self.uint(t.registry_revision);
        self.uint(t.trust_revision);
        self.uint(t.schema_version.into());
        self.uint(t.policy_version);
    }

    pub fn transition(&mut self, t: Transition) {
        self.record(41, 5);
        self.bytes(&t.operation.0);
        self.uint(match t.kind {
            ChangeKind::Grant => 1,
            ChangeKind::Denial => 2,
            ChangeKind::CloseEnrollment => 3,
            ChangeKind::Publish => 4,
            ChangeKind::Failover => 5,
            ChangeKind::ReissueEnrollment => 6,
            ChangeKind::RecoveryBinding => 7,
            ChangeKind::DeviceTrust => 8,
            ChangeKind::WriterTransfer => 9,
            ChangeKind::ActivateReplacement => 10,
        });
        self.tuple(t.predecessor);
        self.tuple(t.successor);
        self.bytes(&t.change.0);
    }
}

pub(super) struct Decode<'a>(pub &'a [u8]);

impl Decode<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (data, tail) = self.0.split_at_checked(N).ok_or(Fault::Integrity)?;
        self.0 = tail;
        data.try_into().map_err(|_| Fault::Integrity)
    }

    pub fn end(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Fault::Integrity)
        }
    }

    pub fn record(&mut self, kind: u8, fields: u8) -> Result<()> {
        if self.take::<4>()? != [0x82 + fields, 24, kind, 2] {
            return Err(Fault::Integrity);
        }
        Ok(())
    }

    pub fn uint(&mut self) -> Result<u64> {
        let (n, min) = match self.take::<1>()?[0] {
            v @ 0..=23 => return Ok(v.into()),
            24 => (u64::from(self.take::<1>()?[0]), 24),
            25 => (u16::from_be_bytes(self.take()?).into(), 256),
            26 => (u32::from_be_bytes(self.take()?).into(), 65536),
            27 => (u64::from_be_bytes(self.take()?), 4294967296),
            _ => return Err(Fault::Integrity),
        };
        if n < min {
            return Err(Fault::Integrity);
        }
        Ok(n)
    }

    pub fn bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        let valid = match N {
            16 => self.take::<1>()? == [0x50],
            32 | 64 => self.take::<2>()? == [0x58, N as u8],
            _ => false,
        };
        if !valid {
            return Err(Fault::Integrity);
        }
        self.take()
    }

    pub fn flag(&mut self) -> Result<bool> {
        match self.uint()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Fault::Integrity),
        }
    }

    pub fn position(&mut self) -> Result<Position> {
        Ok(Position {
            revision: self.uint()?,
            digest: Digest(self.bytes()?),
        })
    }

    pub fn tuple(&mut self) -> Result<AuthorityTuple> {
        self.record(40, 15)?;
        Ok(AuthorityTuple {
            installation: InstallationId(self.bytes()?),
            primary: InstanceId(self.bytes()?),
            writer: InstanceId(self.bytes()?),
            recovery_epoch: self.uint()?,
            writer_epoch: self.uint()?,
            state: match self.uint()? {
                1 => State::Enrolling,
                2 => State::Empty,
                3 => State::Serving,
                4 => State::Blocked,
                5 => State::Recovery,
                _ => return Err(Fault::Integrity),
            },
            enrollment_closed: self.flag()?,
            authorization: self.position()?,
            publication: self.position()?,
            registry_revision: self.uint()?,
            trust_revision: self.uint()?,
            schema_version: self.uint()?.try_into().map_err(|_| Fault::Integrity)?,
            policy_version: self.uint()?,
        })
    }

    pub fn optional_transition(&mut self) -> Result<Option<Transition>> {
        if self.0.first() == Some(&0xf6) {
            self.0 = &self.0[1..];
            Ok(None)
        } else {
            self.transition().map(Some)
        }
    }

    pub fn transition(&mut self) -> Result<Transition> {
        self.record(41, 5)?;
        Ok(Transition {
            operation: OperationId(self.bytes()?),
            kind: match self.uint()? {
                1 => ChangeKind::Grant,
                2 => ChangeKind::Denial,
                3 => ChangeKind::CloseEnrollment,
                4 => ChangeKind::Publish,
                5 => ChangeKind::Failover,
                6 => ChangeKind::ReissueEnrollment,
                7 => ChangeKind::RecoveryBinding,
                8 => ChangeKind::DeviceTrust,
                9 => ChangeKind::WriterTransfer,
                10 => ChangeKind::ActivateReplacement,
                _ => return Err(Fault::Integrity),
            },
            predecessor: self.tuple()?,
            successor: self.tuple()?,
            change: Digest(self.bytes()?),
        })
    }
}

/// A journal frame consists of an unsigned length followed by a signed record.
pub fn read_frame(reader: &mut impl std::io::Read) -> Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    if reader.read(&mut length[..1]).map_err(io)? == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut length[1..])
        .map_err(|_| Fault::Integrity)?;
    let len = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_FRAME).contains(&len) {
        return Err(Fault::Integrity);
    }
    let mut bytes = vec![0; len];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| Fault::Integrity)?;
    Ok(Some(bytes))
}

pub fn write_frame(writer: &mut impl std::io::Write, bytes: &[u8]) -> Result<()> {
    if !(1..=MAX_FRAME).contains(&bytes.len()) {
        return Err(Fault::Integrity);
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(io)?;
    writer.write_all(bytes).map_err(io)?;
    writer.flush().map_err(io)
}
