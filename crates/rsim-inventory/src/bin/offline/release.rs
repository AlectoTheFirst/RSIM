use crate::offline::{self, Result, failed};
use rsim_inventory::{
    backup::{Package, Receipt, SetTrust},
    custody::{
        self, Approval, ApprovalPolicy, FileProvider, KeyRef, OfflineDevice, Pin, Purpose,
        Recipient, ReleaseDevice,
    },
    recovery::import::{
        graph_keys::{GraphKeys, Reader},
        handoff::{Approver, Evidence, RELEASE, Target},
    },
    runtime::{Manifest, MountConfig, Version},
    security::{Digest, Fault, InstallationId, InstanceId, Position},
};
use rsim_store::{immutable::Store, parts};
use serde::Deserialize;
use std::{
    fs::{self, File, Permissions},
    io::Read,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/var/lib/rsim/archive";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    target: Target,
    graph_digest: [u8; 32],
    replacement: Option<Replacement>,
    successor: Manifest,
    recovered: MountConfig,
    custody: MountConfig,
    recipient: [u8; 16],
    recovery: Version,
    public_key: [u8; 32],
    signing_key: [u8; 32],
    archive_key: [u8; 32],
    custodians: Vec<Approver>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    graph_digest: [u8; 32],
    mount: MountConfig,
}

impl Settings {
    fn approvals(&self) -> Result<(Receipt, ApprovalPolicy, Vec<Approval>)> {
        use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
        let file = File::from(
            openat2(
                CWD,
                "/run/rsim/approval/release.json",
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map_err(failed)?,
        );
        if !file.metadata().map_err(failed)?.is_file() {
            return Err(Fault::Integrity);
        }
        let mut bytes = Vec::new();
        file.take(8193).read_to_end(&mut bytes).map_err(failed)?;
        if bytes.len() > 8192 {
            return Err(Fault::Oversize);
        }
        let input: Evidence = serde_json::from_slice(&bytes).map_err(failed)?;
        self.target.authorization(&self.custodians, input)
    }

    fn recovery_pin(&self) -> Pin {
        Pin {
            key: KeyRef {
                installation: InstallationId(self.target.site),
                purpose: Purpose::Recovery,
                recipient: InstanceId(self.recipient),
                id: self.recovery.id,
                version: self.recovery.version,
            },
            fingerprint: Digest(self.recovery.fingerprint),
        }
    }

    fn deposits(&self) -> Result<(GraphKeys, Option<FileProvider>)> {
        if self.recovered.path != Path::new("/var/lib/rsim/recovered")
            || self.custody.path != Path::new("/var/lib/rsim/custody")
            || self.recovered.owner != RELEASE
            || self.custody.owner != RELEASE
            || self.successor.site != self.target.site
            || self.successor.publication_key != self.target.publication_key
            || self.successor.registry_key != self.target.registry_key
        {
            return Err(Fault::Forbidden);
        }
        let roots = GraphKeys::load(Path::new("/run/rsim/keys/graph.json"), self.graph_digest)?;
        let recovered = self.recovered.clone().into();
        let custody = self.custody.clone().into();
        if let Some(replacement) = &self.replacement {
            if replacement.mount.owner != RELEASE
                || replacement.mount.path != Path::new("/run/rsim/keys/replacement")
                || replacement.mount.mount_id == self.custody.mount_id
            {
                return Err(Fault::Forbidden);
            }
            let graph = GraphKeys::load(
                Path::new("/run/rsim/keys/replacement.json"),
                replacement.graph_digest,
            )?;
            roots.replacement_destination(
                &recovered,
                &custody,
                self.recovery_pin(),
                &graph,
                self.target.writer,
            )?;
            let provider = graph.replacement(
                &roots,
                self.target.writer,
                replacement.mount.clone().into(),
                &self.successor,
            )?;
            Ok((roots, Some(provider)))
        } else {
            if !self.target.drill {
                return Err(Fault::Forbidden);
            }
            roots.destination(&recovered, &custody, self.recovery_pin(), &self.successor)?;
            Ok((roots, None))
        }
    }
}

pub(super) fn run() -> Result<()> {
    let p = offline::profile("key-release", RELEASE)?;
    let config: Settings = serde_json::from_value(p.settings.clone()).map_err(failed)?;
    let target = &config.target;
    offline::check(&p, target)?;
    let (receipt, policy, approvals) = config.approvals()?;
    let (roots, replacement) = config.deposits()?;
    let store = Store::open(Path::new(ROOT)).map_err(failed)?;
    let pin = config.recovery_pin();
    let trust = SetTrust {
        recipient: Recipient::new(pin.key, config.public_key).map_err(failed)?,
        signing_key: config.signing_key,
        archive_key: config.archive_key,
        digest: target.set,
        sequence: target.sequence,
    };
    let package = Package::authenticate(&store, &trust, &receipt)?;
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| custody::Error::Denied)
    };
    let request = target.request();
    let device = OfflineDevice::open(
        config.custody.clone().into(),
        pin,
        policy,
        request.destination,
        now,
    )
    .map_err(failed)?;
    let records = roots.release_records(package.escrow())?;
    offline::check(&p, target)?;
    let released = device
        .release(request, &records, &approvals)
        .map_err(failed)?;
    let (key, keys) = roots.install(config.recovered.clone().into(), request, released, || {
        offline::check(&p, target)
    })?;
    let decoder =
        || parts::Decoder::installed("/usr/local/bin/rsim-table-decoder".into()).map_err(failed);
    let prior = Reader::open(&keys, target, &roots.source, &store, decoder()?)?;
    let access = prior.access()?;
    let previous = Position {
        revision: target.counter - 1,
        digest: Digest(target.parent),
    };
    let verified = package.inspect(&key, &roots.source.trust(), previous, &access)?;
    let next = Reader::open(
        replacement.as_ref().unwrap_or(&keys),
        target,
        &config.successor,
        &store,
        decoder()?,
    )?;
    let next_access = next.access()?;
    let successor = store
        .verify(
            &config.successor.trust(),
            &next_access,
            target.counter,
            target.successor,
        )
        .map_err(failed)?;
    // Bind only after the complete first pass. A stale socket blocks reuse.
    let listener = UnixListener::bind(offline::SOCKET).map_err(failed)?;
    fs::set_permissions(offline::SOCKET, Permissions::from_mode(0o660)).map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let socket = offline::wait(target, || listener.accept().map(|(s, _)| s))?;
    offline::check(&p, target)?;
    target
        .send(socket, &verified, &successor, &next_access)
        .map_err(failed)
}
