use super::*;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, ResolveFlags, StatxFlags, openat2, statx};
use rustix::io::Errno;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// The host preflight supplies the current mount ID and directory identity.
/// The provider checks them on every use, including after a remount.
#[derive(Clone)]
pub struct Mount {
    pub path: PathBuf,
    pub mount_id: u64,
    pub device: u64,
    pub inode: u64,
    pub owner: u32,
}

fn unavailable<T>(_: T) -> Error {
    Error::ProviderUnavailable
}

fn mount_id(file: &File) -> Result<u64> {
    let mask = StatxFlags::MNT_ID;
    let stat = statx(file, "", AtFlags::EMPTY_PATH, mask).map_err(unavailable)?;
    if stat.stx_mask & mask.bits() == 0 {
        return Err(Error::ProviderUnavailable);
    }
    Ok(stat.stx_mnt_id)
}

fn name(id: &[u8; 32]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

impl Mount {
    pub(crate) fn directory(&self) -> Result<File> {
        if !self.path.is_absolute() || self.owner != rustix::process::geteuid().as_raw() {
            return Err(Error::Denied);
        }
        let dir = File::from(
            openat2(
                CWD,
                &self.path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            )
            .map_err(unavailable)?,
        );
        let meta = dir.metadata().map_err(unavailable)?;
        if meta.uid() != self.owner || !matches!(meta.mode() & 0o7777, 0o500 | 0o700) {
            return Err(Error::Denied);
        }
        if mount_id(&dir)? != self.mount_id || meta.dev() != self.device || meta.ino() != self.inode
        {
            return Err(Error::ProviderUnavailable);
        }
        Ok(dir)
    }

    pub(crate) fn empty_destination(&self) -> Result<()> {
        let dir = self.directory()?;
        if dir.metadata().map_err(unavailable)?.mode() & 0o7777 != 0o700 {
            return Err(Error::Denied);
        }
        let entries = rustix::fs::Dir::read_from(&dir).map_err(unavailable)?;
        for entry in entries {
            if !matches!(
                entry.map_err(unavailable)?.file_name().to_bytes(),
                b"." | b".."
            ) {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    fn file(&self, dir: &File, id: &[u8; 32], create: bool) -> Result<File> {
        let (flags, mode) = if create {
            (OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY, Mode::RUSR)
        } else {
            (OFlags::RDONLY, Mode::empty())
        };
        let file = File::from(
            openat2(
                dir,
                name(id),
                flags | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
                mode,
                ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH | ResolveFlags::NO_XDEV,
            )
            .map_err(|e| match e {
                Errno::NOENT if !create => Error::MissingVersion,
                Errno::EXIST | Errno::LOOP | Errno::ACCESS => Error::Denied,
                _ => Error::ProviderUnavailable,
            })?,
        );
        let meta = file.metadata().map_err(unavailable)?;
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.mode() & 0o7777 != 0o400
            || meta.nlink() != 1
            || meta.dev() != self.device
            || mount_id(&file)? != self.mount_id
        {
            return Err(Error::Denied);
        }
        Ok(file)
    }

    pub(super) fn append(&self, id: &[u8; 32], bytes: &[u8]) -> Result<()> {
        let dir = self.directory()?;
        let mut file = self.file(&dir, id, true)?;
        file.write_all(bytes).map_err(unavailable)?;
        file.sync_all().map_err(unavailable)?;
        dir.sync_all().map_err(unavailable)
    }

    pub(crate) fn retained_record(&self, domain: &[u8], id: &[u8]) -> Result<Option<Vec<u8>>> {
        let dir = self.directory()?;
        let name = hash(&[b"rsim.retention.v2\0", domain, id]);
        let mut file = match self.file(&dir, &name, false) {
            Ok(f) => f,
            Err(Error::MissingVersion) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut data = Vec::new();
        (&mut file)
            .take(4097)
            .read_to_end(&mut data)
            .map_err(unavailable)?;
        if !(1..=4096).contains(&data.len()) {
            return Err(Error::Integrity);
        }
        file.sync_all().map_err(unavailable)?;
        dir.sync_all().map_err(unavailable)?;
        Ok(Some(data))
    }

    pub(crate) fn retain_record(&self, domain: &[u8], id: &[u8], data: &[u8]) -> Result<()> {
        if id.is_empty() || !(1..=4096).contains(&data.len()) {
            return Err(Error::Integrity);
        }
        if let Some(prior) = self.retained_record(domain, id)? {
            if prior != data {
                return Err(Error::Integrity);
            }
            return Ok(());
        }
        let name = hash(&[b"rsim.retention.v2\0", domain, id]);
        self.append(&name, data)
    }

    fn key_file(&self, pin: Pin) -> Result<File> {
        let dir = self.directory()?;
        let file = self.file(&dir, &pin.key.index(), false)?;
        if file.metadata().map_err(unavailable)?.len() != 32 {
            return Err(Error::Integrity);
        }
        Ok(file)
    }

    fn read_key(&self, pin: Pin) -> Result<KeyMaterial> {
        let mut file = self.key_file(pin)?;
        let mut material = KeyMaterial(Zeroizing::new([0; 32]));
        file.read_exact(&mut material.0[..]).map_err(unavailable)?;
        if Pin::new(pin.key, &material) != pin {
            return Err(Error::Integrity);
        }
        Ok(material)
    }

    /// The offsite receipt precedes creation of any live root.
    pub fn provision(
        &self,
        key: KeyRef,
        recipient: Recipient,
        archive: Custodian,
        deposit: impl FnOnce(&Escrow) -> Result<[u8; 64]>,
    ) -> Result<Pin> {
        key.check()?;
        if key.purpose == Purpose::Recovery
            || recipient.key.purpose != Purpose::Recovery
            || key.installation != recipient.key.installation
        {
            return Err(Error::Denied);
        }
        self.directory()?;
        let material = KeyMaterial::generate()?;
        let escrow = recipient.escrow(key, &material)?;
        let pin = escrow.pin;
        let signature = deposit(&escrow)?;
        archive.verify(&escrow.receipt_message(), &signature)?;
        self.append(&key.index(), &material.0[..])?;
        Ok(pin)
    }
}

/// No open operation generates a key or changes the mount.
pub struct FileProvider {
    mount: Mount,
    inventory: Inventory,
}

impl FileProvider {
    pub fn open(mount: Mount, inventory: Inventory) -> Result<Self> {
        mount.directory()?;
        Ok(Self { mount, inventory })
    }

    /// Check the assigned file's identity, permissions and size at startup.
    /// Key use still requires a current grant and a matching fingerprint.
    pub(crate) fn require_file(&self, key: KeyRef) -> Result<()> {
        self.mount
            .key_file(self.inventory.live(key, false)?)
            .map(drop)
    }

    fn root(&self, key: KeyRef, write: bool) -> Result<KeyMaterial> {
        if key.purpose == Purpose::Recovery {
            return Err(Error::Denied);
        }
        self.mount.read_key(self.inventory.live(key, write)?)
    }

    pub fn recipient(&self, key: KeyRef) -> Result<Recipient> {
        self.root(key, false)?.recipient(key)
    }

    pub fn open_credential(
        &self,
        key: KeyRef,
        binding: Binding,
        envelope: &[u8],
    ) -> Result<Credential> {
        if !key.purpose.credential() {
            return Err(Error::Denied);
        }
        self.root(key, false)?
            .open(key, binding, envelope)
            .map(Credential)
    }

    pub fn with_naming_key<R>(&self, key: KeyRef, f: impl FnOnce(&[u8; 32]) -> R) -> Result<R> {
        if key.purpose != Purpose::ContentNaming {
            return Err(Error::Denied);
        }
        Ok(self.root(key, false)?.with_bytes(f))
    }

    fn signer(&self, key: KeyRef, write: bool) -> Result<Ed25519KeyPair> {
        if !key.purpose.signing() {
            return Err(Error::Denied);
        }
        let seed = self.root(key, write)?;
        Ed25519KeyPair::from_seed_unchecked(&seed.0[..]).map_err(|_| Error::Integrity)
    }

    pub fn verification_key(&self, key: KeyRef) -> Result<[u8; 32]> {
        self.signer(key, false)?
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::Integrity)
    }

    /// The codec supplies the exact domain separator and canonical message.
    pub fn sign(&self, key: KeyRef, domain_message: &[u8]) -> Result<[u8; 64]> {
        self.signer(key, true)?
            .sign(domain_message)
            .as_ref()
            .try_into()
            .map_err(|_| Error::Integrity)
    }
}

impl Provider for FileProvider {
    fn verification_key(&self, key: KeyRef) -> Result<[u8; 32]> {
        FileProvider::verification_key(self, key)
    }

    fn validate(&self, key: KeyRef) -> Result<()> {
        self.root(key, false).map(drop)
    }

    fn wrap(&self, key: KeyRef, binding: Binding, material: &KeyMaterial) -> Result<Vec<u8>> {
        if !key.purpose.wrapping() {
            return Err(Error::Denied);
        }
        self.root(key, true)?.wrap(key, binding, material)
    }

    fn unwrap(&self, key: KeyRef, binding: Binding, bytes: &[u8]) -> Result<KeyMaterial> {
        if !key.purpose.wrapping() {
            return Err(Error::Denied);
        }
        self.root(key, false)?.unwrap(key, binding, bytes)
    }
}

/// The offline device holds the key and consumed nonces on the same independent mount.
pub struct OfflineDevice<T> {
    mount: Mount,
    pin: Pin,
    policy: ApprovalPolicy,
    destination: InstanceId,
    time: T,
}

impl<T: Fn() -> Result<u64>> OfflineDevice<T> {
    /// The offline operator provisions a separate recovery root.
    pub fn provision(
        mount: &Mount,
        key: KeyRef,
        policy: &ApprovalPolicy,
    ) -> Result<(Pin, Recipient)> {
        if key.purpose != Purpose::Recovery {
            return Err(Error::Denied);
        }
        let material = KeyMaterial::generate()?;
        let public = material.recipient(key)?;
        let pin = Pin::new(key, &material);
        // Bind the independent policy to the root file before exposing its public key.
        let commitment = policy.commitment()?;
        mount.append(&hash(&[b"rsim.policy.v2\0", &key.index()]), &commitment)?;
        mount.append(&key.index(), &material.0[..])?;
        Ok((pin, public))
    }

    pub fn open(
        mount: Mount,
        pin: Pin,
        policy: ApprovalPolicy,
        destination: InstanceId,
        time: T,
    ) -> Result<Self> {
        if pin.key.purpose != Purpose::Recovery {
            return Err(Error::Denied);
        }
        let device = Self {
            mount,
            pin,
            policy,
            destination,
            time,
        };
        device.check_policy()?;
        Ok(device)
    }

    fn check_policy(&self) -> Result<()> {
        let dir = self.mount.directory()?;
        let id = hash(&[b"rsim.policy.v2\0", &self.pin.key.index()]);
        let mut record = self.mount.file(&dir, &id, false)?;
        let mut commitment = [0; 32];
        record.read_exact(&mut commitment).map_err(unavailable)?;
        if record.metadata().map_err(unavailable)?.len() != 32
            || commitment != self.policy.commitment()?
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

/// Isolated key jobs install recovered roots on new, private mounts.
pub struct RecoveredKey {
    request: ReleaseRequest,
    pin: Pin,
    material: KeyMaterial,
}

impl RecoveredKey {
    pub fn request(&self) -> ReleaseRequest {
        self.request
    }

    pub(crate) fn backup_generation(
        &self,
        set: Digest,
    ) -> Result<rsim_store::codec::Generation<'_>> {
        if self.pin.key.purpose != Purpose::Backup || self.request.set != set {
            return Err(Error::Denied);
        }
        self.material
            .backup_generation(self.pin.key.installation.0, self.pin.key.id)
            .map_err(|_| Error::Integrity)
    }

    pub fn pin(&self) -> Pin {
        self.pin
    }

    /// Preserve the keyed logical identifiers when changing the writer.
    /// The new binding requires its own independently acknowledged deposit.
    pub(crate) fn reissue_naming(
        &self,
        mount: &Mount,
        next: KeyRef,
        recipient: Recipient,
        archive: Custodian,
        deposit: impl FnOnce(&Escrow) -> Result<[u8; 64]>,
    ) -> Result<Pin> {
        next.check()?;
        let old = self.pin.key;
        if self.request.purpose != RecoveryOperation::ReplaceSite
            || old.purpose != Purpose::ContentNaming
            || next.purpose != old.purpose
            || next.installation != old.installation
            || next.recipient == old.recipient
            || next.version <= old.version
            || recipient.key.installation != next.installation
            || recipient.key.purpose != Purpose::Recovery
        {
            return Err(Error::Denied);
        }
        mount.directory()?;
        let escrow = recipient.escrow(next, &self.material)?;
        let receipt = deposit(&escrow)?;
        archive.verify(&escrow.receipt_message(), &receipt)?;
        mount.append(&next.index(), &self.material.0[..])?;
        Ok(escrow.pin)
    }

    pub fn install(self, mount: &Mount) -> Result<Pin> {
        if self.pin.key.purpose.signing() || self.pin.key.purpose == Purpose::Recovery {
            return Err(Error::Denied);
        }
        mount.append(&self.pin.key.index(), &self.material.0[..])?;
        Ok(self.pin)
    }
}

impl<T: Fn() -> Result<u64>> ReleaseDevice for OfflineDevice<T> {
    type Output = Vec<RecoveredKey>;

    fn release(
        &self,
        request: ReleaseRequest,
        records: &[Escrow],
        approvals: &[Approval],
    ) -> Result<Self::Output> {
        self.check_policy()?;
        if request.installation != self.pin.key.installation
            || request.destination != self.destination
            || records
                .iter()
                .any(|r| r.recipient.key != self.pin.key || r.pin.key.purpose == Purpose::Recovery)
        {
            return Err(Error::Denied);
        }
        let mut last = (self.time)()?;
        let verified = VerifiedRelease::verify(&self.policy, request, records, approvals, last)?;
        let mut fresh = || {
            let now = (self.time)()?;
            if now < last || now >= request.expires_at {
                return Err(Error::Denied);
            }
            last = now;
            Ok(())
        };
        let message = request.message(records)?;
        let id = hash(&[
            b"rsim.consumed.v2\0",
            &request.installation.0,
            &request.nonce,
        ]);
        fresh()?;
        self.mount.append(&id, &hash(&[&message]))?;
        let key = self.mount.read_key(self.pin)?;
        let mut recovered = Vec::new();
        for record in verified.records() {
            fresh()?;
            let bytes = key.open(self.pin.key, record.pin.binding(), &record.ciphertext)?;
            let material = KeyMaterial::from_slice(&bytes)?;
            if Pin::new(record.pin.key, &material) != record.pin {
                return Err(Error::Integrity);
            }
            recovered.push(RecoveredKey {
                request,
                pin: record.pin,
                material,
            });
        }
        fresh()?;
        Ok(recovered)
    }
}

#[cfg(test)]
pub(crate) fn fixture_mount(path: PathBuf) -> Mount {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = File::open(&path).unwrap();
    let meta = dir.metadata().unwrap();
    Mount {
        path,
        owner: meta.uid(),
        inode: meta.ino(),
        device: meta.dev(),
        mount_id: mount_id(&dir).unwrap(),
    }
}

#[cfg(test)]
pub(super) fn fixture_path(mount: &Mount, key: KeyRef) -> PathBuf {
    mount.path.join(name(&key.index()))
}
