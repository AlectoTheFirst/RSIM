//! Public records for first installation and subsequent root versions.
use super::*;
use crate::runtime::Version;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub site: [u8; 16],
    pub purpose: u8,
    pub recipient: [u8; 16],
    pub id: [u8; 32],
    pub version: u64,
}

impl Slot {
    pub fn key(self) -> Result<KeyRef> {
        use Purpose::*;
        let purpose = match self.purpose {
            1 => Store,
            2 => RegistryBootstrap,
            3 => IndexBootstrap,
            4 => ContentNaming,
            5 => Device,
            6 => Federation,
            7 => Git,
            8 => Webhook,
            9 => Audit,
            10 => Backup,
            11 => Database,
            12 => AuthoritySignature,
            13 => PublicationSignature,
            14 => RegistrySignature,
            15 => SetSignature,
            16 => Recovery,
            _ => return Err(Error::Denied),
        };
        let key = KeyRef {
            installation: InstallationId(self.site),
            purpose,
            recipient: InstanceId(self.recipient),
            id: self.id,
            version: self.version,
        };
        key.check()?;
        if self.version > i64::MAX as u64 {
            return Err(Error::Denied);
        }
        Ok(key)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub site: [u8; 16],
    pub recipient: [u8; 16],
    pub root: Version,
    pub public_key: [u8; 32],
}

impl Recovery {
    pub fn recipient(self) -> Result<Recipient> {
        if self.root.fingerprint == [0; 32] {
            return Err(Error::Denied);
        }
        let key = Slot {
            site: self.site,
            purpose: Purpose::Recovery as u8,
            recipient: self.recipient,
            id: self.root.id,
            version: self.root.version,
        };
        Recipient::new(key.key()?, self.public_key)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Deposit {
    pub slot: Slot,
    pub recovery: Recovery,
    pub fingerprint: [u8; 32],
    pub ciphertext: Vec<u8>,
}

impl Deposit {
    pub fn new(slot: Slot, recovery: Recovery, escrow: &Escrow) -> Result<Self> {
        if escrow.pin.key != slot.key()? || escrow.recipient != recovery.recipient()? {
            return Err(Error::Denied);
        }
        Ok(Self {
            slot,
            recovery,
            fingerprint: escrow.pin.fingerprint.0,
            ciphertext: escrow.ciphertext.clone(),
        })
    }

    fn escrow(&self, slot: Slot, recovery: Recovery) -> Result<Escrow> {
        let key = slot.key()?;
        let recipient = recovery.recipient()?;
        if self.slot != slot
            || key.purpose == Purpose::Recovery
            || recovery.site != slot.site
            || self.recovery.recipient()? != recipient
            || self.recovery.root.fingerprint != recovery.root.fingerprint
            || self.fingerprint == [0; 32]
        {
            return Err(Error::Denied);
        }
        let pin = Pin {
            key,
            fingerprint: Digest(self.fingerprint),
        };
        let header = recipient.context(pin.binding())?;
        // RSH2 adds a 32-byte encapsulation, the 32-byte root and its 16-byte tag.
        if self.ciphertext.len() != header.len() + 80 || !self.ciphertext.starts_with(&header) {
            return Err(Error::Integrity);
        }
        Ok(Escrow {
            pin,
            recipient,
            ciphertext: self.ciphertext.clone(),
        })
    }

    /// The archive can acknowledge at most one deposit per immutable slot.
    pub fn retain(&self, mount: &Mount, slot: Slot, recovery: Recovery) -> Result<Vec<u8>> {
        let record = self.escrow(slot, recovery)?;
        let name = hash(&[b"rsim.deposit.v1\0", &record.pin.key.index()]);
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Integrity)?;
        mount.append(&name, &bytes)?;
        Ok(record.receipt_message())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Archived {
    pub deposit: Deposit,
    pub signature: Vec<u8>,
}

impl Archived {
    pub fn verified(
        &self,
        site: InstallationId,
        purpose: Purpose,
        recovery: Recovery,
        archive: [u8; 32],
    ) -> Result<(Escrow, Digest)> {
        let record = self.deposit.escrow(self.deposit.slot, recovery)?;
        if record.pin.key.installation != site
            || record.pin.key.purpose != purpose
            || archive == [0; 32]
        {
            return Err(Error::Denied);
        }
        crate::pilot::verified(&archive, b"", &record.receipt_message(), &self.signature)
            .ok_or(Error::Integrity)?;
        Ok((record, Digest(hash(&[&self.signature]))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn only_a_durable_receipt_for_the_selected_slot_can_stage_a_key() {
        let offline = tempfile::tempdir().unwrap();
        let live = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let archive = fixture_mount(remote.path().into());
        let signer = Ed25519KeyPair::generate().unwrap();
        let owner = Ed25519KeyPair::generate().unwrap();
        let custodian = Custodian {
            id: InstanceId([2; 16]),
            verification_key: signer.public_key().as_ref().try_into().unwrap(),
        };
        let policy = ApprovalPolicy::Owner(Custodian {
            id: InstanceId([3; 16]),
            verification_key: owner.public_key().as_ref().try_into().unwrap(),
        });
        let slot = Slot {
            site: [1; 16],
            purpose: 1,
            recipient: [4; 16],
            id: [5; 32],
            version: 1,
        };
        let off = Slot {
            purpose: 16,
            recipient: [6; 16],
            id: [7; 32],
            ..slot
        };
        let (pin, receiver) = OfflineDevice::<fn() -> Result<u64>>::provision(
            &fixture_mount(offline.path().into()),
            off.key().unwrap(),
            &policy,
        )
        .unwrap();
        let recovery = Recovery {
            site: slot.site,
            recipient: off.recipient,
            root: pin.into(),
            public_key: receiver.public_key(),
        };
        let mut receipt = None;
        let pin = fixture_mount(live.path().into())
            .provision(slot.key().unwrap(), receiver, custodian, |record| {
                let deposit = Deposit::new(slot, recovery, record)?;
                let other = Slot { version: 2, ..slot };
                assert!(deposit.retain(&archive, other, recovery).is_err());
                let bytes = deposit.retain(&archive, slot, recovery)?;
                assert_eq!(std::fs::read_dir(live.path()).unwrap().count(), 0);
                assert_eq!(std::fs::read_dir(remote.path()).unwrap().count(), 1);
                assert!(deposit.retain(&archive, slot, recovery).is_err());
                let signature = signer.sign(&bytes).as_ref().to_vec();
                receipt = Some(Archived {
                    deposit,
                    signature: signature.clone(),
                });
                Ok(signature.try_into().unwrap())
            })
            .unwrap();
        let bytes = serde_json::to_vec(&receipt.unwrap()).unwrap();
        let mut entry: Archived = serde_json::from_slice(&bytes).unwrap();
        let site = InstallationId(slot.site);
        let check =
            |e: &Archived| e.verified(site, Purpose::Store, recovery, custodian.verification_key);
        let (escrow, digest) = check(&entry).unwrap();
        assert!(pin == escrow.pin);
        assert!(digest == Digest(hash(&[&entry.signature])));
        assert!(
            entry
                .verified(site, Purpose::Audit, recovery, custodian.verification_key)
                .is_err()
        );
        entry.signature[0] ^= 1;
        assert!(check(&entry).is_err());
        entry.signature[0] ^= 1;
        entry.deposit.fingerprint[0] ^= 1;
        assert!(check(&entry).is_err());
        entry.deposit.fingerprint[0] ^= 1;
        entry.deposit.ciphertext.pop();
        assert!(check(&entry).is_err());
    }
}
