//! Synthetic E14 observer. This executable has no credential, approval,
//! query or export channel. It accepts only a completely empty key mount.
#[cfg(target_os = "linux")]
mod probe {
    use rsim_inventory::{
        custody::{Error, FileProvider, Inventory, Mount, Provider, Status},
        pilot,
        recovery::import::{graph_keys::Reader, handoff::Target},
        runtime::{Manifest, MountConfig, Runtime},
        security::{Fault, InstallationId},
    };
    use rsim_store::{codec::sha256, immutable::Store, parts::Decoder};
    use serde::Deserialize;
    use std::{fs, os::unix::fs::MetadataExt, path::PathBuf};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Request {
        manifest: Manifest,
        target: Target,
        store: PathBuf,
        empty: MountConfig,
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn run() -> Option<()> {
        let [file, pin]: [String; 2] = std::env::args()
            .skip(1)
            .collect::<Vec<_>>()
            .try_into()
            .ok()?;
        let bytes = pilot::credential(std::path::Path::new(&file)).ok()?;
        if hex(&sha256(&bytes)) != pin {
            return None;
        }
        let Request {
            manifest,
            target,
            store,
            empty,
        } = serde_json::from_slice(&bytes).ok()?;
        target.check().ok()?;
        if manifest.site != target.site
            || target.counter < 2
            || empty.owner == 0
            || !store.is_absolute()
            || fs::canonicalize(&store).ok()? != store
            || fs::read_dir(&empty.path).ok()?.next().is_some()
        {
            return None;
        }
        let meta = fs::symlink_metadata(&store).ok()?;
        let root = Store::open(&store).ok()?;
        let counter = target.counter.checked_sub(1)?;
        root.signed_roots(
            &manifest.trust(),
            (meta.dev(), meta.ino()),
            counter,
            target.parent,
        )
        .ok()?;
        for hash in [
            target.set,
            manifest.registry.envelope,
            manifest.index.envelope,
        ] {
            root.envelope(hash).ok()?;
        }
        let empty = Mount::from(empty);
        let config = manifest.config(empty.clone(), store, None).ok()?;
        if !matches!(Runtime::new(config), Err(Fault::MissingVersion)) {
            return None;
        }
        let roots = manifest.roots();
        let pins = [roots.store, roots.registry, roots.index, roots.naming];
        let mut inventory = Inventory::new(InstallationId(target.site));
        for pin in pins {
            inventory.register(pin, Status::ReadOnly).ok()?;
        }
        let provider = FileProvider::open(empty.clone(), inventory).ok()?;
        for pin in pins {
            if provider.validate(pin.key) != Err(Error::MissingVersion) {
                return None;
            }
        }
        let decoder = Decoder::installed("/usr/local/bin/rsim-table-decoder".into()).ok()?;
        if !matches!(
            Reader::open(&provider, &target, &manifest, &root, decoder),
            Err(Fault::Integrity)
        ) || fs::read_dir(empty.path).ok()?.next().is_some()
        {
            return None;
        }
        target.check().ok()?;
        println!(
            "{}",
            serde_json::json!({
                "case":"E14","test":"ordinary_startup_and_read","set":hex(&target.set),
                "operation":hex(&target.operation),"publication":hex(&target.parent),
                "missing_versions":4,"assertions":2,"profile_digest":pin
            })
        );
        Some(())
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if probe::run().is_some() {
        return std::process::ExitCode::SUCCESS;
    }
    eprintln!("Ordinary copy evidence incomplete");
    std::process::ExitCode::FAILURE
}
