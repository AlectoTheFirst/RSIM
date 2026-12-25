use rsim_inventory::{
    audit,
    installation::{Recovery, Source, link},
    recovery::{Outcome, Step, import::handoff::Target},
    runtime::Version,
};
use rsim_store::codec::sha256;
use std::os::unix::net::UnixStream;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offline {
    target: Target,
    database: String,
    password: PathBuf,
    ca: PathBuf,
    audit_device: Device,
    database_device: u64,
    audit_keys: Device,
    audit_version: Version,
    recipient: [u8; 16],
    capacity: u32,
    operator_socket: PathBuf,
    operator_uid: u32,
    credential_socket: PathBuf,
    reader_socket: PathBuf,
    plan: [u8; 32],
    requests: u64,
    witness: [u8; 32],
    account: Option<String>,
    has_snapshot: bool,
    replay: Option<Replay>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replay {
    queue_socket: PathBuf,
    queue_uid: u32,
    journal: audit::Relay,
}

impl Replay {
    fn queue(
        &self,
        target: &Target,
        control: &Recovery<'_, '_>,
        verified: [u8; 32],
    ) -> Option<[u8; 32]> {
        use aws_lc_rs::rand::{SecureRandom, SystemRandom};
        let own = rustix::process::geteuid().as_raw();
        if [0, own, self.journal.uid].contains(&self.queue_uid)
            || !self.queue_socket.is_absolute()
            || self.queue_socket == self.journal.endpoint
            || target.drill
        {
            return None;
        }
        let mut channel = UnixStream::connect(&self.queue_socket).ok()?;
        if rustix::net::sockopt::socket_peercred(&channel)
            .ok()?
            .uid
            .as_raw()
            != self.queue_uid
        {
            return None;
        }
        channel
            .set_read_timeout(Some(Duration::from_secs(300)))
            .ok()?;
        channel
            .set_write_timeout(Some(Duration::from_secs(3)))
            .ok()?;
        let mut challenge = [0; 32];
        SystemRandom::new().fill(&mut challenge).ok()?;
        let head = authority::initial_record(control.authority());
        let data = [target.operation.as_slice(), &challenge, &head].concat();
        authority::write_frame(&mut channel, &data).ok()?;
        let receipt = authority::read_frame(&mut channel).ok()??;
        if receipt.len() != 64 || receipt[..32] != challenge || receipt[32..] == [0; 32] {
            return None;
        }
        target.check().ok()?;
        Some(sha256(
            &[
                b"rsim.recovery.reconciliation.v2\0".as_slice(),
                &target.operation,
                &verified,
                &head,
                &checkpoint(control.checkpoint()),
                &self.journal.sink,
                &receipt[32..],
            ]
            .concat(),
        ))
    }
}

fn private_listener(path: &Path) -> Option<UnixListener> {
    if !path.is_absolute() {
        return None;
    }
    let listener = UnixListener::bind(path).ok()?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).ok()?;
    listener.set_nonblocking(true).ok()?;
    Some(listener)
}

fn bounded_peer(listener: UnixListener, uid: u32, target: &Target) -> Option<UnixStream> {
    let start = rsim_inventory::pilot::boottime()?;
    loop {
        target.check().ok()?;
        if rsim_inventory::pilot::boottime()?.checked_sub(start)? >= Duration::from_secs(900) {
            return None;
        }
        match listener.accept() {
            Ok((socket, _)) => {
                if rustix::net::sockopt::socket_peercred(&socket)
                    .ok()?
                    .uid
                    .as_raw()
                    != uid
                {
                    return None;
                }
                socket.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
                socket
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .ok()?;
                return Some(socket);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(_) => return None,
        }
    }
}

struct Operator(UnixStream);
impl Operator {
    fn request(&mut self, action: u8, payload: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        authority::write_frame(&mut self.0, &[&[action][..], payload].concat()).ok()?;
        channel::read(&mut self.0).ok()
    }

    fn signature(&mut self, action: u8, payload: &[u8]) -> Option<[u8; 64]> {
        self.request(action, payload)?.as_slice().try_into().ok()
    }

    fn outcome(
        &mut self,
        step: Step,
        previous: [u8; 32],
        payload: &[u8],
        key: [u8; 32],
    ) -> Option<([u8; 32], Outcome)> {
        let response = self.request(step as u8, &[previous.as_slice(), payload].concat())?;
        let outcome = Outcome::from_response(step, previous, &response).ok()?;
        let observed = outcome.observed;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        if observed > now || now - observed > 300 {
            return None;
        }
        let message = outcome.message().ok()?;
        rsim_inventory::pilot::verified(&key, &[], &message, &outcome.signature)?;
        Some((
            sha256(&[message.as_slice(), &outcome.signature].concat()),
            outcome,
        ))
    }
}
fn checkpoint(c: audit::Checkpoint) -> Vec<u8> {
    [&c.position.to_be_bytes()[..], &c.digest].concat()
}

impl Offline {
    async fn run(
        self,
        journal: &mut Journal,
        isolation: [u8; 16],
        supervisor: [u8; 32],
    ) -> Option<()> {
        let t = &self.target;
        t.check().ok()?;
        let head = journal.head();
        if head.installation.0 != t.site
            || head.primary.0 != t.primary
            || head.writer.0 != t.writer
            || head.recovery_epoch != t.recovery_epoch
            || head.writer_epoch != t.writer_epoch
            || head.publication.digest.0 != t.successor
            || head.publication.revision != t.counter
            || [t.owner, [0; 32]].contains(&supervisor)
            || [[0; 32], t.owner, supervisor].contains(&self.witness)
            || [0, 65524, 65525].contains(&self.operator_uid)
            || !self.operator_socket.is_absolute()
            || t.drill != self.account.is_none()
            || !(2..=6).contains(&self.requests)
            || self.replay.is_some() == t.drill
            || self.has_snapshot != (self.requests > 2)
            || self.requests == 4
        {
            return None;
        }
        let target = link::target(self.plan).ok()?;
        let config = self.database.parse::<tokio_postgres::Config>().ok()?;
        if config.get_user() != Some("rsim_authority")
            || config.get_password().is_some()
            || config.get_ssl_mode() != tokio_postgres::config::SslMode::Require
        {
            return None;
        }
        let ca = private_file(&self.ca)?;
        let db =
            Db::with_password_file(config, Some(std::str::from_utf8(&ca).ok()?), self.password)
                .ok()?;
        let mut operator = Operator(UnixStream::connect(&self.operator_socket).ok()?);
        if rustix::net::sockopt::socket_peercred(&operator.0)
            .ok()?
            .uid
            .as_raw()
            != self.operator_uid
        {
            return None;
        }
        operator
            .0
            .set_read_timeout(Some(Duration::from_secs(120)))
            .ok()?;
        operator
            .0
            .set_write_timeout(Some(Duration::from_secs(3)))
            .ok()?;
        let reader = private_listener(&self.reader_socket)?;
        let client = private_listener(&self.credential_socket)?;
        let key = KeyRef {
            installation: head.installation,
            recipient: InstanceId(self.recipient),
            purpose: Purpose::Audit,
            id: self.audit_version.id,
            version: self.audit_version.version,
        };
        let mut inventory = Inventory::new(head.installation);
        inventory
            .register(
                Pin {
                    key,
                    fingerprint: Digest(self.audit_version.fingerprint),
                },
                Status::Active,
            )
            .ok()?;
        let provider = FileProvider::open(self.audit_keys.mount(), inventory).ok()?;
        let namespace = if t.drill {
            audit::Namespace::Drill(isolation)
        } else {
            audit::Namespace::Recovery(isolation)
        };
        let mut audit = audit::Journal::create(
            audit::JournalConfig {
                mount: self.audit_device.mount(),
                database_device: self.database_device,
                key,
                epoch: t.recovery_epoch,
                namespace,
                capacity: self.capacity,
            },
            &provider,
        )
        .ok()?;
        let wrapped = audit.wrapped_key();
        let initial = [
            &t.operation[..],
            &isolation,
            &checkpoint(audit.checkpoint()),
            wrapped,
        ]
        .concat();
        let ack = operator.signature(10, &initial)?;
        rsim_inventory::pilot::verified(&supervisor, b"rsim.recovery.audit.v2\0", &initial, &ack)?;
        let mut control = Recovery::new(&db, journal, &mut audit, t.owner)
            .await
            .ok()?;
        let reset = control.approval_message(&target);
        let binding = t
            .admission(reset, self.plan, self.requests, self.witness)
            .ok()?;
        let approved = operator.request(1, &[binding.as_slice(), &reset].concat())?;
        if approved.len() != 160 {
            return None;
        }
        let prior: [u8; 32] = approved[..32].try_into().ok()?;
        if prior == [0; 32] {
            return None;
        }
        rsim_inventory::pilot::verified(
            &supervisor,
            &[],
            &[binding.as_slice(), &prior].concat(),
            &approved[32..96],
        )?;
        t.check().ok()?;
        let access = control
            .reset(&target, approved[96..].try_into().ok()?)
            .await
            .ok()?;
        let counts = control.inventory(t.operation).await.ok()?;
        let mut reset_report = checkpoint(control.checkpoint());
        for n in counts {
            reset_report.extend(n.to_be_bytes());
        }
        let (reset_proof, reset_outcome) =
            operator.outcome(Step::Reset, prior, &reset_report, supervisor)?;
        {
            let mut socket = bounded_peer(client, 65524, t)?;
            if authority::read_frame(&mut socket).ok()??.as_slice() != self.plan {
                return None;
            }
            channel::write(&mut socket, access.verifier.expose().as_bytes()).ok()?;
        }
        let batch = link::serve(
            &mut control,
            bounded_peer(reader, 65525, t)?,
            self.plan,
            self.requests,
        )
        .await
        .ok()?;
        let end = control.checkpoint();
        let (verified, proof) = operator.outcome(
            Step::Verify,
            reset_proof,
            &batch.encode().ok()?,
            self.witness,
        )?;
        if proof.observed < reset_outcome.observed
            || proof.evidence[0].1 != batch.answers()
            || proof.evidence[3].1 != end.digest
            || proof.evidence[4].1 != batch.revocation()
        {
            return None;
        }
        t.check().ok()?;
        if t.drill {
            return Some(());
        }
        let replay = self.replay?;
        if [supervisor, t.owner, self.witness].contains(&replay.journal.sink)
            || [self.operator_uid, 65524, 65525]
                .iter()
                .any(|uid| [replay.queue_uid, replay.journal.uid].contains(uid))
        {
            return None;
        }
        let mut delivery = replay
            .journal
            .delivery(head.installation, t.expires_at)
            .ok()?;
        let account = self.account?;
        let source = Source::peer(std::net::Ipv4Addr::LOCALHOST.into());
        let message = control.binding_message(&account, true);
        let approval = operator.signature(2, &[verified.as_slice(), &message].concat())?;
        {
            let password = operator.request(3, &message)?;
            t.check().ok()?;
            control
                .bind(
                    source,
                    access.emergency.expose(),
                    &account,
                    std::str::from_utf8(&password).ok()?,
                    true,
                    approval,
                )
                .await
                .ok()?;
        }
        {
            let confirm = operator.request(4, &message)?;
            t.check().ok()?;
            control
                .confirm(source, &account, std::str::from_utf8(&confirm).ok()?)
                .await
                .ok()?;
        }
        control
            .confirm_emergency_denied(source, access.emergency.expose(), &account)
            .await
            .ok()?;
        control.inventory(t.operation).await.ok()?;
        control
            .replay(&mut delivery, replay.journal.batch)
            .await
            .ok()?;
        let reconciliation = replay.queue(t, &control, verified)?;
        let report = [checkpoint(control.checkpoint()), reconciliation.to_vec()].concat();
        let (ready, permanent) =
            operator.outcome(Step::PermanentAccess, verified, &report, supervisor)?;
        if permanent.observed < proof.observed || permanent.evidence[3].1 != reconciliation {
            return None;
        }
        let message = control
            .activation_message(t.operation, ready, self.has_snapshot, t.expires_at)
            .ok()?;
        let signature = operator.signature(8, &message)?;
        t.check().ok()?;
        let live = control
            .activate(
                t.operation,
                ready,
                self.has_snapshot,
                t.expires_at,
                signature,
            )
            .await
            .ok()?;
        control
            .replay(&mut delivery, replay.journal.batch)
            .await
            .ok()?;
        let mut receipt = checkpoint(control.checkpoint());
        receipt.extend(authority::initial_record(live));
        let ack = operator.signature(9, &receipt)?;
        rsim_inventory::pilot::verified(&supervisor, b"rsim.recovery.staged.v2\0", &receipt, &ack)
    }
}
