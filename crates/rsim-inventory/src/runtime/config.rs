use super::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Public identity of one immutable root. The field in the signed profile
/// determines its purpose, never the contents of an envelope.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub id: Digest,
    pub version: u64,
    pub fingerprint: Digest,
}

impl From<Pin> for Version {
    fn from(pin: Pin) -> Self {
        Self {
            id: pin.key.id,
            version: pin.key.version,
            fingerprint: pin.fingerprint.0,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub key: Version,
    pub id: Digest,
    pub envelope: Digest,
}

/// Public references for a single active generation. A KEK change updates
/// the Store version. A generation retirement also changes generation.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub site: [u8; 16],
    pub instance: [u8; 16],
    pub publication_key: Digest,
    pub registry_key: Digest,
    pub max_objects: usize,
    pub max_bytes: usize,
    pub store: Version,
    pub registry: Bootstrap,
    pub index: Bootstrap,
    pub naming: Version,
    pub generation: Digest,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountConfig {
    pub path: PathBuf,
    pub mount_id: u64,
    pub device: u64,
    pub inode: u64,
    pub owner: u32,
}

impl From<Mount> for MountConfig {
    fn from(m: Mount) -> Self {
        Self {
            path: m.path,
            mount_id: m.mount_id,
            device: m.device,
            inode: m.inode,
            owner: m.owner,
        }
    }
}

impl From<MountConfig> for Mount {
    fn from(m: MountConfig) -> Self {
        Self {
            path: m.path,
            mount_id: m.mount_id,
            device: m.device,
            inode: m.inode,
            owner: m.owner,
        }
    }
}

/// Supplied by host admission. Contains no key material or provider endpoints
/// taken from the store.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub site: [u8; 16],
    pub instance: [u8; 16],
    pub mount: MountConfig,
    pub root: PathBuf,
    pub manifest: Manifest,
    pub signer: Option<Version>,
    pub table_bytes: usize,
    pub headroom: usize,
    pub workers: usize,
    pub request_bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Roots {
    pub store: Pin,
    pub registry: Pin,
    pub index: Pin,
    pub naming: Pin,
}

impl Roots {
    pub(crate) fn all(self) -> [Pin; 4] {
        [self.store, self.registry, self.index, self.naming]
    }
}

impl Manifest {
    /// Copy the two external wraps into a fresh backup or recovery root.
    /// Their hashes come from the independently authenticated manifest.
    /// An interrupted destination remains unpublished and cannot be reused.
    pub fn copy_bootstrap(
        &self,
        source: &Store,
        target: &Store,
        check: impl Fn() -> Result<()>,
    ) -> Result<()> {
        self.validate(None)?;
        for digest in [self.registry.envelope, self.index.envelope] {
            check()?;
            let bytes = source.envelope(digest).map_err(store_fault)?;
            check()?;
            if target.put_envelope(&bytes).map_err(store_fault)? != digest {
                return Err(Fault::Integrity);
            }
            check()?;
        }
        Ok(())
    }

    pub fn trust(&self) -> Trust {
        Trust {
            installation: self.site,
            publication_key: self.publication_key,
            registry_key: self.registry_key,
            max_objects: self.max_objects,
            max_bytes: self.max_bytes,
        }
    }

    fn pin(&self, v: Version, purpose: Purpose) -> Pin {
        Pin {
            key: KeyRef {
                installation: InstallationId(self.site),
                recipient: InstanceId(self.instance),
                purpose,
                id: v.id,
                version: v.version,
            },
            fingerprint: crate::security::Digest(v.fingerprint),
        }
    }

    pub fn roots(&self) -> Roots {
        Roots {
            store: self.pin(self.store, Purpose::Store),
            registry: self.pin(self.registry.key, Purpose::RegistryBootstrap),
            index: self.pin(self.index.key, Purpose::IndexBootstrap),
            naming: self.pin(self.naming, Purpose::ContentNaming),
        }
    }

    pub(crate) fn validate(&self, signer: Option<Pin>) -> Result<()> {
        let mut ids = BTreeSet::new();
        if self.site == [0; 16]
            || self.instance == [0; 16]
            || self.max_objects == 0
            || self.max_bytes < 16 * 1024
        {
            return Err(Fault::Integrity);
        }
        for id in [
            self.publication_key,
            self.registry_key,
            self.registry.id,
            self.index.id,
            self.generation,
            self.registry.envelope,
            self.index.envelope,
        ] {
            if id == [0; 32] || !ids.insert(id) {
                return Err(Fault::Integrity);
            }
        }
        for pin in self.roots().all().into_iter().chain(signer) {
            if pin.key.installation.0 != self.site
                || pin.key.recipient.0 != self.instance
                || pin.fingerprint.0 == [0; 32]
                || pin.key.id == [0; 32]
                || !ids.insert(pin.key.id)
                || pin.key.version == 0
                || pin.key.version > i64::MAX as u64
            {
                return Err(Fault::Integrity);
            }
        }
        if signer.is_some_and(|s| s.key.purpose != Purpose::PublicationSignature) {
            return Err(Fault::Forbidden);
        }
        Ok(())
    }

    pub fn config(&self, mount: Mount, root: PathBuf, signer: Option<Pin>) -> Result<Config> {
        self.validate(signer)?;
        Ok(Config {
            site: self.site,
            instance: self.instance,
            mount: mount.into(),
            root,
            manifest: *self,
            signer: signer.map(Version::from),
            table_bytes: 640 << 20,
            headroom: 64 << 20,
            workers: 1,
            request_bytes: 512 << 20,
        })
    }
}

impl Config {
    pub(super) fn signer(&self) -> Option<Pin> {
        self.signer
            .map(|v| self.manifest.pin(v, Purpose::PublicationSignature))
    }

    pub(super) fn startup_provider(&self) -> Result<FileProvider> {
        let provider = self.provider()?;
        for pin in self.manifest.roots().all().into_iter().chain(self.signer()) {
            provider.require_file(pin.key).map_err(provider_fault)?;
        }
        Ok(provider)
    }

    pub(super) fn provider(&self) -> Result<FileProvider> {
        if self.site != self.manifest.site
            || self.instance != self.manifest.instance
            || self.mount.path == self.root
        {
            return Err(Fault::Forbidden);
        }
        let signer = self.signer();
        self.manifest.validate(signer)?;
        let mut inventory = Inventory::new(InstallationId(self.site));
        for pin in self.manifest.roots().all() {
            inventory
                .register(pin, Status::ReadOnly)
                .map_err(provider_fault)?;
        }
        if let Some(pin) = signer {
            inventory
                .register(pin, Status::Active)
                .map_err(provider_fault)?;
        }
        FileProvider::open(self.mount.clone().into(), inventory).map_err(provider_fault)
    }
}

#[cfg(test)]
mod startup {
    use super::*;
    use crate::custody::{Custodian, Recipient, fixture_mount};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn copied_profile_requires_each_independent_application_key() {
        let copies = tempfile::tempdir().unwrap();
        let private = tempfile::tempdir().unwrap();
        let missing = tempfile::tempdir().unwrap();
        let keys = fixture_mount(private.path().into());
        let archive = Ed25519KeyPair::generate().unwrap();
        let custodian = Custodian {
            id: InstanceId([19; 16]),
            verification_key: archive.public_key().as_ref().try_into().unwrap(),
        };
        let key = |purpose: Purpose| KeyRef {
            installation: InstallationId([17; 16]),
            purpose,
            id: [purpose as u8; 32],
            recipient: InstanceId([18; 16]),
            version: 1,
        };
        let recipient = Recipient::new(key(Purpose::Recovery), [29; 32]).unwrap();
        let provision = |purpose| {
            keys.provision(key(purpose), recipient, custodian, |record| {
                Ok(archive
                    .sign(&record.receipt_message())
                    .as_ref()
                    .try_into()
                    .unwrap())
            })
            .unwrap()
        };
        let signer = provision(Purpose::PublicationSignature);
        let manifest = Manifest {
            site: [17; 16],
            instance: [18; 16],
            publication_key: [50; 32],
            registry_key: [51; 32],
            max_objects: 32,
            max_bytes: 1 << 20,
            store: provision(Purpose::Store).into(),
            registry: Bootstrap {
                key: provision(Purpose::RegistryBootstrap).into(),
                id: [52; 32],
                envelope: [53; 32],
            },
            index: Bootstrap {
                key: provision(Purpose::IndexBootstrap).into(),
                id: [54; 32],
                envelope: [55; 32],
            },
            naming: provision(Purpose::ContentNaming).into(),
            generation: [56; 32],
        };
        let config = manifest
            .config(keys, copies.path().into(), Some(signer))
            .unwrap();
        let encoded = serde_json::to_vec(&config).unwrap();
        let profile = || serde_json::from_slice::<Config>(&encoded).unwrap();
        let granted = profile().startup_provider().unwrap();
        for pin in manifest.roots().all().into_iter().chain(Some(signer)) {
            granted.validate(pin.key).unwrap();
        }
        let mut no_keys = profile();
        no_keys.mount = fixture_mount(missing.path().into()).into();
        assert!(matches!(
            no_keys.startup_provider(),
            Err(Fault::MissingVersion)
        ));
        let mut no_directory = profile();
        no_directory.mount.path = copies.path().join("unmounted");
        assert!(matches!(
            no_directory.startup_provider(),
            Err(Fault::ProviderUnavailable)
        ));
        for i in 0..5 {
            let mut other = profile();
            match i {
                0 => other.manifest.store.version += 1,
                1 => other.manifest.registry.key.version += 1,
                2 => other.manifest.index.key.version += 1,
                3 => other.manifest.naming.version += 1,
                _ => other.signer.as_mut().unwrap().version += 1,
            }
            assert!(matches!(
                other.startup_provider(),
                Err(Fault::MissingVersion)
            ));
        }
        assert!(profile().startup_provider().is_ok());
    }
}
