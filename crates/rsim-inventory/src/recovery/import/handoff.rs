//! Single-use local transfer. Both jobs have independently signed commitments.
use super::{
    Db, Descriptor, Error, InstanceId, OperationId, Plan, Restored, Result, StagedGraph,
    VerifiedDump,
};
use crate::{
    backup::Receipt,
    custody::{Approval, ApprovalPolicy, Custodian, RecoveryOperation, ReleaseRequest},
    security::{Digest, Fault, InstallationId},
};
use rsim_store::{codec::sha256, immutable::Access};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read, Write},
    os::unix::{fs::MetadataExt, net::UnixStream},
    path::Path,
    time::{Duration, Instant},
};

pub const RELEASE: u32 = 65517;
pub const RESTORE: u32 = 65527;
const INTERVAL: Duration = Duration::from_secs(30);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub site: [u8; 16],
    pub operation: [u8; 16],
    pub primary: [u8; 16],
    pub writer: [u8; 16],
    pub owner: [u8; 32],
    pub set: [u8; 32],
    pub sequence: u64,
    pub marker: [u8; 32],
    pub dump: [u8; 32],
    pub length: u64,
    pub parent: [u8; 32],
    pub counter: u64,
    pub successor: [u8; 32],
    pub recovery_epoch: u64,
    pub writer_epoch: u64,
    pub publication_key: [u8; 32],
    pub registry_key: [u8; 32],
    pub nonce: [u8; 32],
    pub expires_at: u64,
    pub drill: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    id: [u8; 16],
    key: [u8; 32],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    set: Vec<u8>,
    escrow: Vec<u8>,
    signatures: Vec<Vec<u8>>,
}

impl Evidence {
    pub fn receipt(&self) -> std::result::Result<Receipt, Fault> {
        Ok(Receipt {
            set: self
                .set
                .as_slice()
                .try_into()
                .map_err(|_| Fault::Integrity)?,
            escrow: self
                .escrow
                .as_slice()
                .try_into()
                .map_err(|_| Fault::Integrity)?,
        })
    }
}

fn rejected<T>(_: T) -> Error {
    Error::Source
}

fn valid_peer(socket: &UnixStream, own: u32, peer: u32) -> Result<()> {
    let identity = rustix::net::sockopt::socket_peercred(socket).map_err(rejected)?;
    if identity.uid.as_raw() != peer || rustix::process::geteuid().as_raw() != own {
        return Err(Error::Source);
    }
    socket.set_read_timeout(Some(INTERVAL)).map_err(rejected)?;
    socket.set_write_timeout(Some(INTERVAL)).map_err(rejected)
}

impl Target {
    pub fn authorization(
        &self,
        signers: &[Approver],
        input: Evidence,
    ) -> std::result::Result<(Receipt, ApprovalPolicy, Vec<Approval>), Fault> {
        authorize(self.owner, signers, input)
    }
}

pub(crate) fn authorize(
    owner_key: [u8; 32],
    signers: &[Approver],
    input: Evidence,
) -> std::result::Result<(Receipt, ApprovalPolicy, Vec<Approval>), Fault> {
    let receipt = input.receipt()?;
    let custodians: Vec<_> = signers
        .iter()
        .map(|u| Custodian {
            id: InstanceId(u.id),
            verification_key: u.key,
        })
        .collect();
    let policy = match custodians.as_slice() {
        [owner] if owner.verification_key == owner_key => ApprovalPolicy::Owner(*owner),
        [a, b] => ApprovalPolicy::Enterprise([*a, *b]),
        _ => return Err(Fault::Forbidden),
    };
    if input.signatures.len() != custodians.len() {
        return Err(Fault::Forbidden);
    }
    let approvals = custodians
        .iter()
        .zip(input.signatures)
        .map(|(who, s)| {
            Ok(Approval {
                signer: who.id,
                signature: s.try_into().map_err(|_| Fault::Integrity)?,
            })
        })
        .collect::<std::result::Result<Vec<_>, Fault>>()?;
    Ok((receipt, policy, approvals))
}

impl Target {
    pub fn request(&self) -> ReleaseRequest {
        let t = self;
        ReleaseRequest {
            installation: InstallationId(t.site),
            operation: OperationId(t.operation),
            destination: InstanceId(t.primary),
            set: Digest(t.set),
            purpose: if t.drill {
                RecoveryOperation::Drill
            } else {
                RecoveryOperation::ReplaceSite
            },
            nonce: t.nonce,
            expires_at: t.expires_at,
        }
    }

    pub fn admission(
        &self,
        reset: [u8; 32],
        plan: [u8; 32],
        requests: u64,
        witness: [u8; 32],
    ) -> Result<[u8; 32]> {
        self.check()?;
        if !matches!(requests, 2 | 3 | 5 | 6) || [reset, plan, witness].contains(&[0; 32]) {
            return Err(Error::Source);
        }
        Ok(sha256(
            &[
                b"rsim.recovery.admission.v2\0".as_slice(),
                &reset,
                &plan,
                &sha256(&serde_json::to_vec(self).map_err(rejected)?),
                &requests.to_be_bytes(),
                &witness,
            ]
            .concat(),
        ))
    }

    pub fn check(&self) -> Result<()> {
        if [self.site, self.operation, self.primary, self.writer].contains(&[0; 16])
            || self.primary == self.writer
            || self.counter == 0
            || self.registry_key == self.publication_key
            || [
                self.owner,
                self.set,
                self.marker,
                self.dump,
                self.parent,
                self.successor,
                self.registry_key,
                self.publication_key,
                self.nonce,
            ]
            .contains(&[0; 32])
            || self.parent == self.successor
            || self.length < 5
            || self.sequence == 0
            || self.recovery_epoch < 2
            || self.writer_epoch < 2
            || [
                self.sequence,
                self.recovery_epoch,
                self.writer_epoch,
                self.counter,
            ]
            .iter()
            .any(|&v| i64::try_from(v).is_err())
            || std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(rejected)?
                .as_secs()
                >= self.expires_at
        {
            return Err(Error::Source);
        }
        Ok(())
    }

    fn fingerprint(&self, root: &str) -> Result<[u8; 32]> {
        self.check()?;
        let meta = std::fs::symlink_metadata(root).map_err(rejected)?;
        if !meta.is_dir() {
            return Err(Error::Source);
        }
        let record = serde_json::to_vec(self).map_err(rejected)?;
        Ok(sha256(
            &[
                b"rsim.handoff.v1\0".as_slice(),
                &meta.dev().to_be_bytes(),
                &meta.ino().to_be_bytes(),
                &record,
            ]
            .concat(),
        ))
    }

    fn check_descriptor(&self, next: &Descriptor) -> Result<()> {
        if next.installation != self.site
            || next.counter != self.counter
            || next.parent != Some(self.parent)
            || next.recovery_epoch != self.recovery_epoch
            || next.writer_epoch != self.writer_epoch
        {
            return Err(Error::Source);
        }
        Ok(())
    }

    /// Check the independently authorized target against the decrypted set and signed successor.
    pub fn plan(&self, dump: &VerifiedDump<'_>, graph: &StagedGraph) -> Result<Plan> {
        self.check()?;
        let plan = Plan::new(
            dump,
            graph,
            OperationId(self.operation),
            InstanceId(self.primary),
            InstanceId(self.writer),
            self.owner,
        )?;
        self.check_descriptor(&plan.next)?;
        if dump.graph().descriptor().digest() != self.parent
            || plan.graph != self.successor
            || plan.marker != self.marker
            || plan.dump != self.dump
            || plan.length != self.length
            || dump.sequence() != self.sequence
            || graph.trust().publication_key != self.publication_key
            || graph.trust().registry_key != self.registry_key
        {
            return Err(Error::Source);
        }
        Ok(plan)
    }

    pub fn send(
        &self,
        mut socket: UnixStream,
        dump: &VerifiedDump<'_>,
        graph: &StagedGraph,
        access: &impl Access,
    ) -> Result<()> {
        valid_peer(&socket, RELEASE, RESTORE)?;
        let plan = self.plan(dump, graph)?;
        let expected = self.fingerprint("/var/lib/rsim/archive")?;
        let mut hello = [0; 32];
        socket.read_exact(&mut hello).map_err(rejected)?;
        if hello != expected {
            return Err(Error::Source);
        }
        socket.set_nonblocking(true).map_err(rejected)?;
        let mut wire = Wire {
            socket,
            check: || self.check().is_ok() && access.check().is_ok(),
        };
        wire.write_all(&expected).map_err(rejected)?;
        for signed in [&plan.descriptor, &plan.registry] {
            let len = u16::try_from(signed.len()).map_err(rejected)?;
            wire.write_all(&len.to_be_bytes()).map_err(rejected)?;
            wire.write_all(signed).map_err(rejected)?;
        }
        // Keep the stream shorter than the signed length until the key job's
        // final verification and access check both succeed.
        let mut body = PendingByte {
            output: wire,
            last: None,
        };
        dump.stream(&mut body)?;
        body.finish().map_err(rejected)
    }

    /// The importer authenticates both signed records before invoking pg_restore.
    pub async fn receive(
        &self,
        mut socket: UnixStream,
        db: &Db,
        program: &Path,
    ) -> Result<Restored> {
        valid_peer(&socket, RESTORE, RELEASE)?;
        let expected = self.fingerprint("/var/lib/rsim/store")?;
        socket.write_all(&expected).map_err(rejected)?;
        let mut reply = [0; 32];
        socket.read_exact(&mut reply).map_err(rejected)?;
        if reply != expected {
            return Err(Error::Source);
        }
        let descriptor = read_signed(&mut socket)?;
        let registry = read_signed(&mut socket)?;
        let signed = Descriptor::verify(
            &descriptor,
            &self.publication_key,
            self.site,
            self.counter,
            self.successor,
        )
        .map_err(rejected)?;
        signed
            .verify_registry(&registry, &self.registry_key)
            .map_err(rejected)?;
        self.check_descriptor(signed.record())?;
        let plan = Plan {
            marker: self.marker,
            dump: self.dump,
            length: self.length,
            sequence: self.sequence as i64,
            operation: OperationId(self.operation),
            primary: InstanceId(self.primary),
            writer: InstanceId(self.writer),
            owner: self.owner,
            next: *signed.record(),
            descriptor,
            registry,
            graph: self.successor,
        };
        socket.set_nonblocking(true).map_err(rejected)?;
        let source = tokio::net::UnixStream::from_std(socket).map_err(rejected)?;
        self.check()?;
        plan.receive(db, program, source).await
    }
}

fn read_signed(input: &mut impl Read) -> Result<Vec<u8>> {
    let mut size = [0; 2];
    input.read_exact(&mut size).map_err(rejected)?;
    let len = usize::from(u16::from_be_bytes(size));
    if !(65..=4096).contains(&len) {
        return Err(Error::Source);
    }
    let mut data = vec![0; len];
    input.read_exact(&mut data).map_err(rejected)?;
    Ok(data)
}

struct Wire<F> {
    socket: UnixStream,
    check: F,
}
impl<F: Fn() -> bool> Write for Wire<F> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let start = Instant::now();
        loop {
            if start.elapsed() >= INTERVAL || !(self.check)() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.socket.write(&bytes[..bytes.len().min(65536)]) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                other => return other,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct PendingByte<W> {
    output: W,
    last: Option<u8>,
}
impl<W: Write> Write for PendingByte<W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if let Some((&tail, rest)) = input.split_last() {
            if let Some(previous) = self.last.replace(tail) {
                self.output.write_all(&[previous])?;
            }
            self.output.write_all(rest)?;
        }
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}
impl<W: Write> PendingByte<W> {
    fn finish(mut self) -> io::Result<()> {
        let last = self.last.take().ok_or(io::ErrorKind::UnexpectedEof)?;
        self.output.write_all(&[last])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_release_never_delivers_final_byte() {
        let mut output = Vec::new();
        let mut pending = PendingByte {
            output: &mut output,
            last: None,
        };
        pending.write_all(b"PG").unwrap();
        pending.write_all(b"DMP").unwrap();
        pending.flush().unwrap();
        assert_eq!(pending.output.as_slice(), b"PGDM");
        pending.finish().unwrap();
        assert_eq!(output, b"PGDMP");
        println!("E12 incomplete_release_never_delivers_final_byte assertions=2");
    }
    #[test]
    fn signed_records_are_bounded_and_exact() {
        for n in [0u16, 64, 4097, u16::MAX] {
            assert!(read_signed(&mut n.to_be_bytes().as_slice()).is_err());
        }
        let mut input = 65u16.to_be_bytes().to_vec();
        input.extend([0; 64]);
        assert!(read_signed(&mut input.as_slice()).is_err());
        input.push(1);
        assert_eq!(read_signed(&mut input.as_slice()).unwrap().len(), 65);
        println!("E12 signed_records_are_bounded_and_exact assertions=6");
    }
}
