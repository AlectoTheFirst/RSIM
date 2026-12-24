use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::io::{Read, Write};

const ANSWER: &[u8] = b"rsim.authority.challenge.v2\0";
const RECEIPT: &[u8] = b"rsim.authority.receipt.v2\0";
const CONTROL: &[u8] = b"rsim.authority.control.v2\0";

/// One check consumes its challenge. The caller supplies the fresh primary
/// read and independently pinned verification key.
pub struct Challenge {
    instance: InstanceId,
    boot: InstanceId,
    nonce: [u8; 32],
}

pub struct VerifiedAuthority {
    primary: AuthorityTuple,
    instance: InstanceId,
    boot: InstanceId,
    checkpoint: Position,
    namespace: Namespace,
}

impl VerifiedAuthority {
    pub fn tuple(&self) -> AuthorityTuple {
        self.primary
    }
    pub fn instance(&self) -> InstanceId {
        self.instance
    }
    pub fn boot(&self) -> InstanceId {
        self.boot
    }
    pub fn checkpoint(&self) -> Position {
        self.checkpoint
    }
    pub fn namespace(&self) -> Namespace {
        self.namespace
    }
}

impl Challenge {
    pub fn new(instance: InstanceId, boot: InstanceId) -> Result<Self> {
        if instance.0 == [0; 16] || boot.0 == [0; 16] {
            return Err(Fault::Authority);
        }
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).map_err(io)?;
        Ok(Self {
            instance,
            boot,
            nonce,
        })
    }

    pub fn request(&self, namespace: Namespace, primary: AuthorityTuple) -> Vec<u8> {
        let mut out = Encode::default();
        out.record(43, 5);
        out.namespace(namespace);
        out.tuple(primary);
        out.bytes(&self.instance.0);
        out.bytes(&self.boot.0);
        out.bytes(&self.nonce);
        out.0
    }

    pub fn verify(
        self,
        namespace: Namespace,
        public: [u8; 32],
        primary: AuthorityTuple,
        answer: &[u8],
    ) -> Result<VerifiedAuthority> {
        namespace.validate(primary)?;
        let mut input = Decode(verify_signed(&public, ANSWER, answer)?);
        input.record(44, 3)?;
        let checkpoint = input.position()?;
        let expected = self.request(namespace, primary);
        if input.0 != expected || checkpoint.revision == 0 {
            return Err(Fault::Authority);
        }
        Ok(VerifiedAuthority {
            primary,
            instance: self.instance,
            boot: self.boot,
            checkpoint,
            namespace,
        })
    }
}

/// Independent public keys pinned in the authority configuration.
#[derive(Clone, Copy)]
pub struct ControlKeys {
    pub coordinator: [u8; 32],
    pub supervisor: [u8; 32],
}

/// Each control request binds the last verified journal position.
pub enum Control<'a> {
    Prepare(&'a Transition),
    EmergencyDeny(&'a Transition),
    Reconcile {
        pending: &'a Transition,
        primary: &'a AuthorityTuple,
        history: Option<&'a Transition>,
        fenced: bool,
    },
    Failover(&'a Transition, &'a [u8; 64]),
    Status(InstallationId),
}

impl Control<'_> {
    pub fn signed(
        &self,
        namespace: Namespace,
        checkpoint: Position,
        sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>,
    ) -> Result<Vec<u8>> {
        let mut out = Encode::default();
        out.record(45, 5);
        out.namespace(namespace);
        out.position(checkpoint);
        match self {
            Self::Prepare(t) | Self::EmergencyDeny(t) => {
                out.uint(if matches!(self, Self::Prepare(_)) {
                    1
                } else {
                    2
                });
                out.transition(**t);
            }
            Self::Reconcile {
                pending,
                primary,
                history,
                fenced,
            } => {
                out.uint(3);
                out.record(48, 4);
                out.transition(**pending);
                out.tuple(**primary);
                if let Some(t) = history {
                    out.transition(**t);
                } else {
                    out.0.push(0xf6);
                }
                out.uint((*fenced).into());
            }
            Self::Failover(t, sig) => {
                out.uint(4);
                out.record(49, 2);
                out.transition(**t);
                out.bytes(*sig);
            }
            Self::Status(site) => {
                let mut nonce = [0; 32];
                SystemRandom::new().fill(&mut nonce).map_err(io)?;
                out.uint(5);
                out.0.push(0x82);
                out.bytes(&site.0);
                out.bytes(&nonce);
            }
        }
        let signature = sign(&[CONTROL, &out.0].concat())?;
        out.0.extend(signature);
        Ok(out.0)
    }
}

/// A control receipt cannot grant access. A coordinator can recover pending
/// work from a new signed status request after losing an acknowledgement.
pub struct ControlReceipt {
    pub checkpoint: Position,
    pub pending: Option<Transition>,
    pub denial: Option<Transition>,
}

pub fn verify_receipt(public: [u8; 32], request: &[u8], receipt: &[u8]) -> Result<ControlReceipt> {
    let mut input = Decode(verify_signed(&public, RECEIPT, receipt)?);
    input.record(47, 5)?;
    let checkpoint = input.position()?;
    if input.bytes::<32>()? != hash(request).0 {
        return Err(Fault::Authority);
    }
    let pending = input.optional_transition()?;
    let denial = input.optional_transition()?;
    input.end()?;
    Ok(ControlReceipt {
        checkpoint,
        pending,
        denial,
    })
}

impl Journal {
    pub fn respond(&self, request: &[u8]) -> Result<Vec<u8>> {
        self.evict_on_loss(self.disk.check())?;
        let mut input = Decode(request);
        input.record(43, 5)?;
        if input.bytes::<16>()? != self.disk.namespace.id()
            || input.tuple()? != self.log.head
            || input.bytes::<16>()? == [0; 16]
            || input.bytes::<16>()? == [0; 16]
            || input.bytes::<32>()? == [0; 32]
            || self.pending().is_some()
            || self.next_denial().is_some()
            || self.log.head.state == State::Blocked
        {
            return Err(Fault::Authority);
        }
        input.end()?;
        let mut out = Encode::default();
        out.record(44, 3);
        out.position(self.checkpoint());
        out.0.extend_from_slice(request);
        if let Some(remote) = &self.disk.remote {
            return self.evict_on_loss(remote.call(request));
        }
        self.evict_on_loss(self.disk.sign(ANSWER, out.0))
    }

    pub fn verify_authority(
        &self,
        primary: AuthorityTuple,
        instance: InstanceId,
        boot: InstanceId,
    ) -> Result<VerifiedAuthority> {
        let challenge = Challenge::new(instance, boot)?;
        let answer = self.respond(&challenge.request(self.disk.namespace, primary))?;
        let verified = self.evict_on_loss(challenge.verify(
            self.disk.namespace,
            self.disk.public,
            primary,
            &answer,
        ))?;
        if verified.checkpoint() != self.checkpoint() {
            return self.evict_on_loss(Err(Fault::Authority));
        }
        Ok(verified)
    }

    // Only the independently pinned coordinator can submit commands. The
    // checkpoint prevents a previous command from mutating a newer journal.
    fn control(&mut self, keys: ControlKeys, request: &[u8]) -> Result<Vec<u8>> {
        let public = keys.coordinator;
        if public == self.disk.public
            || public == [0; 32]
            || public == keys.supervisor
            || keys.supervisor == [0; 32]
        {
            return Err(Fault::Forbidden);
        }
        let body = verify_signed(&public, CONTROL, request)?;
        let mut input = Decode(body);
        input.record(45, 5)?;
        let scope = input.bytes::<16>()?;
        let expected = input.position()?;
        let op = input.uint()?;
        if scope != self.disk.namespace.id() || (op != 5 && expected != self.checkpoint()) {
            return Err(Fault::Authority);
        }
        match op {
            1 | 2 => {
                let t = input.transition()?;
                input.end()?;
                if op == 1 {
                    self.prepare(t)?;
                } else {
                    self.emergency_deny(t)?;
                }
            }
            3 => {
                input.record(48, 4)?;
                let t = input.transition()?;
                let primary = input.tuple()?;
                let history = input.optional_transition()?;
                let fenced = input.flag()?;
                input.end()?;
                if matches!(
                    self.reconcile(t, primary, history, fenced)?,
                    Reconciliation::Isolate | Reconciliation::CarryForward
                ) {
                    return Err(Fault::Authority);
                }
            }
            4 => {
                input.record(49, 2)?;
                let transition = input.transition()?;
                let supervisor_signature = input.bytes()?;
                input.end()?;
                self.prepare_primary_change(transition, keys.supervisor, supervisor_signature)?;
            }
            5 => {
                self.evict_on_loss(self.disk.check())?;
                if input.0.first() != Some(&0x82) {
                    return Err(Fault::Integrity);
                }
                input.0 = &input.0[1..];
                if input.bytes::<16>()? != self.log.head.installation.0
                    || input.bytes::<32>()? == [0; 32]
                {
                    return Err(Fault::Forbidden);
                }
                input.end()?;
            }
            _ => return Err(Fault::Forbidden),
        }
        let mut out = Encode::default();
        out.record(47, 5);
        out.position(self.checkpoint());
        out.bytes(&hash(request).0);
        for pending in [self.pending(), self.next_denial()] {
            if let Some(t) = pending {
                out.transition(t);
            } else {
                out.0.push(0xf6);
            }
        }
        self.evict_on_loss(self.disk.sign(RECEIPT, out.0))
    }
}

pub fn initial_record(t: AuthorityTuple) -> Vec<u8> {
    let mut out = Encode::default();
    out.tuple(t);
    out.0
}

pub fn decode_initial(bytes: &[u8]) -> Result<AuthorityTuple> {
    let mut input = Decode(bytes);
    let initial = input.tuple()?;
    input.end()?;
    Ok(initial)
}

impl Journal {
    /// Dispatch one request on an authenticated channel.
    pub fn exchange(&mut self, control: ControlKeys, request: &[u8]) -> Result<Vec<u8>> {
        if request.len() > wire::MAX_FRAME {
            return Err(Fault::Oversize);
        }
        if request.starts_with(&[0x87, 24, 43, 2]) {
            self.respond(request)
        } else {
            self.control(control, request)
        }
    }
}

/// The supervisor supplies a private duplex channel. Readers can only
/// challenge the current tuple. Administrative requests require a signature.
pub fn serve(
    journal: &mut Journal,
    control: ControlKeys,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> Result<()> {
    while let Some(request) = read_frame(reader)? {
        let response = journal.exchange(control, &request);
        match response {
            Ok(bytes) => write_frame(writer, &bytes)?,
            Err(_) => write_frame(writer, &[0xf6])?,
        }
    }
    Ok(())
}
