//! Public recipients are part of the signed role configuration. The API
//! seals to the exact approved instance. Only the named worker can open.
use crate::{
    custody::{Binding, FileProvider, KeyRef, Purpose, Recipient},
    lease::Lease,
    security::{Fault, InstallationId, InstanceId},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Fault>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Use {
    Device,
    Federation,
    Git,
    Webhook,
}
impl Use {
    pub fn purpose(self) -> Purpose {
        match self {
            Self::Device => Purpose::Device,
            Self::Federation => Purpose::Federation,
            Self::Git => Purpose::Git,
            Self::Webhook => Purpose::Webhook,
        }
    }
    pub fn service(self) -> &'static str {
        match self {
            Self::Device => "rsim_collector",
            Self::Federation => "rsim_api",
            Self::Git => "rsim_git",
            Self::Webhook => "rsim_webhook",
        }
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub usage: Use,
    pub recipient: [u8; 16],
    pub id: [u8; 32],
    pub version: u64,
    pub public: [u8; 32],
}
impl Destination {
    pub fn key(self, site: InstallationId) -> KeyRef {
        KeyRef {
            installation: site,
            purpose: self.usage.purpose(),
            recipient: InstanceId(self.recipient),
            id: self.id,
            version: self.version,
        }
    }
    pub fn check(self, site: InstallationId) -> Result<()> {
        Recipient::new(self.key(site), self.public)
            .map(|_| ())
            .map_err(|_| Fault::Forbidden)
    }
    /// The job may seal replacements only to a recipient listed in its own
    /// independently signed conversion profile. There is no stored-secret read.
    pub fn replace(
        self,
        job: &crate::runtime::Conversion,
        object: [u8; 32],
        revision: u64,
        bytes: &[u8],
    ) -> Result<Envelope> {
        use rsim_store::immutable::Access;
        job.keys.check().map_err(|_| Fault::Authority)?;
        let approved: Vec<Destination> =
            serde_json::from_value(job.profile.settings["replacements"].clone())
                .map_err(|_| Fault::Forbidden)?;
        let mut candidates = approved.iter().filter(|d| d.usage == self.usage);
        let selected = candidates.next().ok_or(Fault::Forbidden)?;
        let site = InstallationId(job.initial.trust().installation);
        if candidates.next().is_some()
            || selected.key(site) != self.key(site)
            || selected.public != self.public
            || revision == 0
            || bytes.is_empty()
        {
            return Err(Fault::Forbidden);
        }
        let recipient =
            Recipient::new(self.key(site), self.public).map_err(|_| Fault::Integrity)?;
        let ciphertext = recipient
            .seal(
                Binding {
                    object,
                    version: revision,
                },
                bytes,
            )
            .map_err(|_| Fault::Integrity)?;
        job.keys.check().map_err(|_| Fault::Authority)?;
        Ok(Envelope {
            usage: self.usage,
            recipient: self.recipient,
            id: self.id,
            version: self.version,
            object,
            revision,
            ciphertext,
        })
    }

    pub fn seal(
        self,
        lease: &Lease,
        usage: Use,
        object: [u8; 32],
        revision: u64,
        bytes: &[u8],
    ) -> Result<Envelope> {
        lease.check()?;
        if lease.service() != "rsim_api"
            || lease.key().purpose != Purpose::Store
            || usage != self.usage
        {
            return Err(Fault::Forbidden);
        }
        let recipient = Recipient::new(self.key(lease.tuple().installation), self.public)
            .map_err(|_| Fault::Integrity)?;
        let ciphertext = recipient
            .seal(
                Binding {
                    object,
                    version: revision,
                },
                bytes,
            )
            .map_err(|_| Fault::Integrity)?;
        lease.check()?;
        Ok(Envelope {
            usage,
            recipient: self.recipient,
            id: self.id,
            version: self.version,
            revision,
            object,
            ciphertext,
        })
    }
}
/// No formatter or serialized secret plaintext on the receiving side.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub usage: Use,
    pub recipient: [u8; 16],
    pub id: [u8; 32],
    pub version: u64,
    pub revision: u64,
    pub object: [u8; 32],
    pub ciphertext: Vec<u8>,
}
impl Envelope {
    pub fn open(
        &self,
        provider: &FileProvider,
        lease: &Lease,
        usage: Use,
        object: [u8; 32],
        revision: u64,
    ) -> Result<Zeroizing<Vec<u8>>> {
        lease.check()?;
        let key = lease.key();
        if self.usage != usage
            || lease.service() != usage.service()
            || key.purpose != usage.purpose()
            || key.recipient.0 != self.recipient
            || key.id != self.id
            || key.version != self.version
            || self.object != object
            || self.revision != revision
            || lease.instance() != key.recipient
        {
            return Err(Fault::Forbidden);
        }
        let secret = provider
            .open_credential(
                key,
                Binding {
                    object,
                    version: revision,
                },
                &self.ciphertext,
            )
            .map_err(|_| Fault::Integrity)?;
        lease.check()?;
        Ok(secret.with_bytes(|bytes| Zeroizing::new(bytes.to_vec())))
    }
}

#[derive(Clone, Default)]
pub struct Recipients(Vec<Destination>);
impl Recipients {
    pub fn new(site: InstallationId, keys: Vec<Destination>) -> Result<Self> {
        for (i, key) in keys.iter().enumerate() {
            key.check(site)?;
            if keys[..i]
                .iter()
                .any(|k| k.usage == key.usage || k.public == key.public || k.id == key.id)
            {
                return Err(Fault::Forbidden);
            }
        }
        Ok(Self(keys))
    }
    pub fn for_use(&self, usage: Use) -> Result<Destination> {
        self.0
            .iter()
            .find(|k| k.usage == usage)
            .copied()
            .ok_or(Fault::MissingVersion)
    }
}
