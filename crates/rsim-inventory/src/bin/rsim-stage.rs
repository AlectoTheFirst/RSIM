//! Offline installation stage. There is no database connection or journal key.
#[cfg(target_os = "linux")]
mod stage {
    use rsim_inventory::{
        authority::initial_record,
        custody::{
            Escrow, FileProvider, Inventory, KeyRef, Mount, Pin, Purpose, Recipient, Status,
        },
        installation::{RegisteredKey, Standalone},
        pilot,
        publication::InitialGraph,
        runtime::{self, MountConfig, Roots, Version},
        security::{Digest, InstallationId, InstanceId},
    };
    use rsim_store::immutable::Trust;
    use serde::Deserialize;
    use std::{
        fs::{File, OpenOptions, Permissions},
        io::Write,
        os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        path::Path,
    };

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Key {
        recipient: [u8; 16],
        root: Version,
        receipt: [u8; 32],
    }
    impl Key {
        fn pin(&self, installation: InstallationId, purpose: Purpose) -> Pin {
            Pin {
                key: KeyRef {
                    installation,
                    purpose,
                    recipient: InstanceId(self.recipient),
                    id: self.root.id,
                    version: self.root.version,
                },
                fingerprint: Digest(self.root.fingerprint),
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct External {
        key: Key,
        purpose: u8,
        ciphertext: Vec<u8>,
        signature: Vec<u8>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Stage {
        site: [u8; 16],
        primary: [u8; 16],
        owner: [u8; 32],
        archive: [u8; 32],
        recovery: Key,
        recovery_public: [u8; 32],
        root: MountConfig,
        keys: MountConfig,
        publisher: MountConfig,
        registrar: MountConfig,
        store: Key,
        registry: Key,
        index: Key,
        naming: Key,
        publication: Key,
        signer: Key,
        external: Vec<External>,
        registry_bootstrap: [u8; 32],
        index_bootstrap: [u8; 32],
        max_objects: usize,
        max_bytes: usize,
        activity: u64,
        denial: u64,
    }

    fn emit(name: &str, bytes: &[u8]) -> Option<()> {
        let mut output = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(Path::new("/var/lib/rsim/setup").join(name))
            .ok()?;
        output.write_all(bytes).ok()?;
        output.sync_all().ok()
    }

    fn provider(mount: MountConfig, pins: &[Pin]) -> Option<FileProvider> {
        let mut inventory = Inventory::new(pins.first()?.key.installation);
        for pin in pins {
            inventory.register(*pin, Status::Active).ok()?;
        }
        FileProvider::open(mount.into(), inventory).ok()
    }

    pub fn run() -> Option<()> {
        let profile = pilot::role("stage").ok()?;
        let s: Stage = serde_json::from_value(profile.settings).ok()?;
        let site = InstallationId(s.site);
        let root: Mount = s.root.into();
        let setup = File::open("/var/lib/rsim/setup").ok()?;
        let meta = setup.metadata().ok()?;
        if profile.writer_epoch != 1
            || !meta.is_dir()
            || meta.uid() != profile.uid
            || meta.mode() & 0o7777 != 0o700
            || root.path != Path::new("/var/lib/rsim/store")
            || s.archive == s.owner
            || s.registry_bootstrap == s.index_bootstrap
            || s.external.len() > 32
        {
            return None;
        }
        let roots = Roots {
            store: s.store.pin(site, Purpose::Store),
            registry: s.registry.pin(site, Purpose::RegistryBootstrap),
            index: s.index.pin(site, Purpose::IndexBootstrap),
            naming: s.naming.pin(site, Purpose::ContentNaming),
        };
        let publisher = s.publication.pin(site, Purpose::PublicationSignature);
        let registrar = s.signer.pin(site, Purpose::RegistrySignature);
        let shared = provider(
            s.keys,
            &[roots.store, roots.registry, roots.index, roots.naming],
        )?;
        let publication = provider(s.publisher, &[publisher])?;
        let registry = provider(s.registrar, &[registrar])?;
        let mut registered = Vec::new();
        for (provider, pin, key) in [
            (&shared, roots.store, &s.store),
            (&shared, roots.registry, &s.registry),
            (&shared, roots.index, &s.index),
            (&shared, roots.naming, &s.naming),
            (&publication, publisher, &s.publication),
            (&registry, registrar, &s.signer),
        ] {
            registered.push(RegisteredKey::new(provider, pin.key, Digest(key.receipt)).ok()?);
        }
        let recipient = Recipient::new(
            s.recovery.pin(site, Purpose::Recovery).key,
            s.recovery_public,
        )
        .ok()?;
        for entry in s.external {
            let purpose = match entry.purpose {
                9 => Purpose::Audit,
                10 => Purpose::Backup,
                12 => Purpose::AuthoritySignature,
                15 => Purpose::SetSignature,
                _ => return None,
            };
            let escrow = Escrow {
                pin: entry.key.pin(site, purpose),
                recipient,
                ciphertext: entry.ciphertext,
            };
            let signature = entry.signature.as_slice().try_into().ok()?;
            if rsim_store::codec::sha256(&entry.signature) != entry.key.receipt {
                return None;
            }
            registered.push(RegisteredKey::witnessed(&escrow, s.archive, signature).ok()?);
        }
        let graph = InitialGraph {
            trust: Trust {
                installation: s.site,
                publication_key: publication.verification_key(publisher.key).ok()?,
                registry_key: registry.verification_key(registrar.key).ok()?,
                max_objects: s.max_objects,
                max_bytes: s.max_bytes,
            },
            writer_epoch: 1,
            recovery_epoch: 1,
            inventory_version: 0,
            publication_signer: publisher.key,
            registry_signer: registrar.key,
            registry_bootstrap: s.registry_bootstrap,
            index_bootstrap: s.index_bootstrap,
        };
        let standalone = Standalone {
            primary: InstanceId(s.primary),
            writer: publisher.key.recipient,
            owner_public: s.owner,
            activity_capacity: s.activity,
            denial_capacity: s.denial,
            root: &root,
            graph: &graph,
            keys: &registered,
        };
        let (install, manifest) =
            runtime::stage(&standalone, &shared, &publication, &registry, roots).ok()?;
        let packet = install.packet();
        if packet.validate().ok()? != install.initial() {
            return None;
        }
        let mut frame = Vec::new();
        rsim_inventory::authority::write_frame(&mut frame, &initial_record(install.initial()))
            .ok()?;
        emit("journal.frame", &frame)?;
        emit("installation.json", &serde_json::to_vec(&packet).ok()?)?;
        emit("manifest.json", &serde_json::to_vec(&manifest).ok()?)?;
        emit("enrollment", install.into_credential().expose().as_bytes())?;
        setup.sync_all().ok()?;
        // Only the newly staged ciphertext is shared with the read-only group.
        let directory = File::open(&root.path).ok()?;
        let stat = directory.metadata().ok()?;
        if stat.gid() != 65532
            || stat.uid() != profile.uid
            || stat.dev() != root.device
            || stat.ino() != root.inode
        {
            return None;
        }
        for entry in std::fs::read_dir(&root.path).ok()? {
            let item = entry.ok()?;
            if !item.file_type().ok()?.is_file() {
                return None;
            }
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(item.path())
                .ok()?;
            let m = file.metadata().ok()?;
            if m.uid() != stat.uid()
                || m.gid() != stat.gid()
                || m.nlink() != 1
                || m.mode() & 0o7777 != 0o400
            {
                return None;
            }
            file.set_permissions(Permissions::from_mode(0o440)).ok()?;
            file.sync_all().ok()?;
        }
        directory
            .set_permissions(Permissions::from_mode(0o750))
            .ok()?;
        directory.sync_all().ok()
    }
}
fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if stage::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("offline installation stage incomplete");
    std::process::ExitCode::FAILURE
}
