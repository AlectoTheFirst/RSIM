//! One pinned cut. A receipt records copying only. Eligibility requires a
//! separate verification of the offsite package.
#[cfg(target_os = "linux")]
mod live {
    use rsim_inventory::{
        authority::peer::Endpoint,
        backup::{self, Archive, Cut, Dump, Receipt, Target},
        custody::{FileProvider, Inventory, KeyRef, Pin, Purpose, Recipient, Status},
        lease::{Request, acquire_lease},
        pilot::{self, HostWatchdog},
        publication::{Operation, PinKind, Selector, pin_publication},
        runtime::{Manifest, MountConfig, Version},
        security::{Digest, Fault, InstallationId, InstanceId, LEASE_LIMIT, OperationId},
    };
    use rsim_store::immutable::Store;
    use serde::Deserialize;
    use std::{path::Path, sync::Arc};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Settings {
        endpoint: Endpoint,
        manifest: Manifest,
        mount: MountConfig,
        backup: Version,
        signing: Version,
        recipient: [u8; 16],
        recovery: Version,
        public_key: [u8; 32],
        archive_key: [u8; 32],
        archive_uid: u32,
        operation: [u8; 16],
        decision: [u8; 16],
        outcome: [u8; 16],
    }
    #[derive(Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Job {
        Copy(Settings),
        Confirm {
            confirm: Settings,
            pin: [u8; 16],
            receipt: Box<backup::Confirmation>,
        },
    }

    fn lost<T>(_: T) -> Fault {
        Fault::Authority
    }

    #[tokio::main]
    pub async fn run() -> Result<(), Fault> {
        let p = pilot::role("backup")?;
        let db = pilot::database(&p)?;
        let (c, pending) = match serde_json::from_value(p.settings).map_err(lost)? {
            Job::Copy(settings) => (settings, None),
            Job::Confirm {
                confirm,
                pin,
                receipt,
            } => (confirm, Some((pin, receipt))),
        };
        let endpoint = &c.endpoint;
        if c.manifest.site != endpoint.site
            || c.mount.path != Path::new("/run/rsim/keys")
            || c.archive_key == [0; 32]
            || c.archive_uid == p.uid
            || c.signing.id == c.backup.id
        {
            return Err(Fault::Forbidden);
        }
        let instance = InstanceId(endpoint.instance);
        let boot = InstanceId(endpoint.boot);
        let site = InstallationId(endpoint.site);
        let journal = endpoint.open()?;
        let watchdog = Arc::new(HostWatchdog::new("backup", endpoint)?);
        let mut keys = Inventory::new(site);
        let mut register = |purpose, v: Version| -> Result<KeyRef, Fault> {
            let key = KeyRef {
                installation: site,
                purpose,
                recipient: instance,
                id: v.id,
                version: v.version,
            };
            keys.register(
                Pin {
                    key,
                    fingerprint: Digest(v.fingerprint),
                },
                Status::Active,
            )
            .map_err(lost)?;
            Ok(key)
        };
        let backup = register(Purpose::Backup, c.backup)?;
        let signing = register(Purpose::SetSignature, c.signing)?;
        let provider = Arc::new(FileProvider::open(c.mount.into(), keys).map_err(lost)?);
        let request = |key| Request {
            key,
            service: "rsim_backup",
            instance,
            boot,
            max_age: LEASE_LIMIT,
        };
        let lease = acquire_lease(
            &db,
            &journal,
            provider.clone(),
            watchdog.clone(),
            request(backup),
        )
        .await?;
        let signer =
            acquire_lease(&db, &journal, provider.clone(), watchdog, request(signing)).await?;
        let store = Store::open(Path::new("/var/lib/rsim/archive")).map_err(lost)?;
        let recipient = Recipient::new(
            KeyRef {
                installation: site,
                purpose: Purpose::Recovery,
                recipient: InstanceId(c.recipient),
                id: c.recovery.id,
                version: c.recovery.version,
            },
            c.public_key,
        )
        .map_err(lost)?;
        let target = Target {
            store: &store,
            recipient,
            signing_lease: &signer,
            signer: &provider,
            archive_key: c.archive_key,
        };
        if let Some((pin, receipt)) = pending {
            receipt.record(&db, &target, &lease, pin).await?;
            println!("original copy confirmed");
            return Ok(());
        }
        let pin = pin_publication(
            &db,
            &lease,
            PinKind::Backup,
            Selector::Current,
            c.manifest.trust(),
        )
        .await?;
        let source = Store::open(Path::new("/var/lib/rsim/store")).map_err(lost)?;
        let inventory = backup::channel::receive(&source, &pin).await?;
        c.manifest
            .copy_bootstrap(&source, &store, || lease.check())?;
        let op = Operation {
            id: OperationId(c.operation),
            decision: c.decision,
            outcome: c.outcome,
        };
        let cut = Cut::begin(&db, pin, op).await?;
        let dump = Dump {
            executable: Path::new("/usr/lib/postgresql/17/bin/pg_dump"),
            ca: Path::new("/run/rsim/db/ca.pem"),
            passfile: Path::new("/run/rsim/db/dump.pgpass"),
        };
        let set = Archive {
            source: &source,
            graph: &inventory,
            target,
        }
        .copy(cut, &dump)
        .await?;
        let receive = async {
            let mut channel = UnixStream::connect("/run/rsim/control/archive.sock")
                .await
                .map_err(lost)?;
            if channel.peer_cred().map_err(lost)?.uid() != c.archive_uid {
                return Err(Fault::Forbidden);
            }
            for msg in [
                set.request().set.as_slice(),
                &set.request().escrow,
                set.recovery(),
            ] {
                lease.check()?;
                signer.check()?;
                channel
                    .write_u32(u32::try_from(msg.len()).map_err(lost)?)
                    .await
                    .map_err(lost)?;
                channel.write_all(msg).await.map_err(lost)?;
            }
            let mut receipt = Receipt {
                set: [0; 64],
                escrow: [0; 64],
            };
            channel.read_exact(&mut receipt.set).await.map_err(lost)?;
            channel
                .read_exact(&mut receipt.escrow)
                .await
                .map_err(lost)?;
            Ok::<_, Fault>(receipt)
        };
        // The archive copies and synchronizes every object before signing.
        // Remain bounded by both grants, including cancellation during I/O.
        let budget = lease.remaining()?.min(signer.remaining()?);
        let receipt = tokio::select! {
            _ = lease.cancelled() => return Err(Fault::Authority),
            _ = signer.cancelled() => return Err(Fault::Authority),
            reply = tokio::time::timeout(budget, receive) => reply,
        }
        .map_err(lost)??;
        signer.check()?;
        set.record_copy(&db, &receipt).await?;
        println!("copy recorded for set {}", set.sequence());
        Ok(())
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if live::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("backup unconfirmed");
    std::process::ExitCode::FAILURE
}
