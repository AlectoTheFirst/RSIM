//! Read a single approved source or successor with recovered roots.
use super::{FileProvider, Manifest, Pin, Provider, Result};
use crate::{
    custody::Binding, recovery::import::handoff::Target, rotation::Current, runtime::Bootstrap,
    security::Fault,
};
use rsim_store::{
    codec::{Generation, Scope, WrappedGeneration},
    immutable::{self, Access, Store},
    parts,
};
use zeroize::Zeroizing;

fn failed<T>(_: T) -> Fault {
    Fault::Integrity
}

type Secret = Zeroizing<[u8; 32]>;
pub struct Reader<'a> {
    keys: &'a FileProvider,
    valid: Box<dyn Fn() -> Result<()> + 'a>,
    manifest: &'a Manifest,
    index: Secret,
    registry: Secret,
    naming: Secret,
    budget: parts::Request,
    decoder: parts::Decoder,
}

impl<'a> Reader<'a> {
    pub fn open(
        keys: &'a FileProvider,
        target: &'a Target,
        manifest: &'a Manifest,
        root: &Store,
        decoder: parts::Decoder,
    ) -> Result<Self> {
        if manifest.site != target.site {
            return Err(Fault::Integrity);
        }
        Self::checked(keys, manifest, root, decoder, move || {
            target.check().map_err(failed)
        })
    }

    pub(super) fn checked(
        keys: &'a FileProvider,
        manifest: &'a Manifest,
        root: &Store,
        decoder: parts::Decoder,
        valid: impl Fn() -> Result<()> + 'a,
    ) -> Result<Self> {
        valid()?;
        manifest.validate(None)?;
        let pins = manifest.roots();
        let unwrap = |pin: Pin, entry: Bootstrap| -> Result<Secret> {
            valid()?;
            let bytes = root.envelope(entry.envelope).map_err(failed)?;
            let material = keys
                .unwrap(
                    pin.key,
                    Binding {
                        object: entry.id,
                        version: 1,
                    },
                    &bytes,
                )
                .map_err(failed)?;
            Ok(material.with_bytes(|k| Zeroizing::new(*k)))
        };
        let index = unwrap(pins.index, manifest.index)?;
        let registry = unwrap(pins.registry, manifest.registry)?;
        let naming = keys
            .with_naming_key(pins.naming.key, |k| Zeroizing::new(*k))
            .map_err(failed)?;
        let budget = parts::Budget::new(640 << 20, 64 << 20, 1)
            .map_err(failed)?
            .request(512 << 20)
            .map_err(failed)?;
        Ok(Self {
            keys,
            valid: Box::new(valid),
            manifest,
            index,
            registry,
            naming,
            budget,
            decoder,
        })
    }
    pub fn access(&self) -> Result<Current<'_, Self>> {
        Current::new(
            self,
            self.keys,
            self.manifest.roots().store.key,
            [self.manifest.generation],
        )
    }
}
impl Access for Reader<'_> {
    fn check(&self) -> immutable::Result<()> {
        (self.valid)().map_err(|_| immutable::Error::Authority)?;
        let pins = self.manifest.roots();
        for pin in [pins.index, pins.registry, pins.naming] {
            self.keys
                .validate(pin.key)
                .map_err(|_| immutable::Error::Authority)?;
        }
        Ok(())
    }
    fn generation(&self, scope: Scope, id: [u8; 32]) -> immutable::Result<Generation<'_>> {
        self.check()?;
        let secret = match scope {
            Scope::IndexBootstrap if id == self.manifest.index.id => &self.index,
            Scope::RegistryBootstrap if id == self.manifest.registry.id => &self.registry,
            _ => return Err(immutable::Error::Authority),
        };
        Ok(Generation::new(self.manifest.site, id, scope, secret)?)
    }
    fn validate(&self, _: &WrappedGeneration) -> immutable::Result<()> {
        Err(immutable::Error::Authority)
    }
    fn naming_key(&self) -> immutable::Result<&[u8; 32]> {
        self.check()?;
        Ok(&self.naming)
    }
    fn table_reader(&self) -> immutable::Result<(&parts::Request, &parts::Decoder)> {
        self.check()?;
        Ok((&self.budget, &self.decoder))
    }
}
