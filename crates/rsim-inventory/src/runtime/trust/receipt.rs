//! The staging receipt confirms durable retention of the proposed change.
//! Only a separate owner and reviewer approval can authorize its use.
use super::super::{
    Access, Digest, Fault, Mount, MountConfig, Result, provider_fault, store_fault,
};
use crate::pilot;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;

const DOMAIN: &[u8] = b"rsim.trust.stage.v1\0";
const MESSAGE: usize = 144;

#[derive(Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct TrustStage {
    site: [u8; 16],
    operation: [u8; 16],
    revision: u64,
    inventory_version: u64,
    policy: Digest,
}

impl TrustStage {
    fn prefix(self) -> Result<Vec<u8>> {
        if self.site == [0; 16]
            || self.operation == [0; 16]
            || self.policy == [0; 32]
            || !(1..=i64::MAX as u64).contains(&self.revision)
            || self.inventory_version > i64::MAX as u64
        {
            return Err(Fault::Integrity);
        }
        Ok([
            self.site.as_slice(),
            &self.operation,
            &self.revision.to_be_bytes(),
            &self.inventory_version.to_be_bytes(),
            &self.policy,
        ]
        .concat())
    }

    fn check(self, message: &[u8]) -> Result<(Digest, Digest)> {
        if message.len() != MESSAGE || !message.starts_with(&self.prefix()?) {
            return Err(Fault::Forbidden);
        }
        let staged = message[80..112].try_into().map_err(|_| Fault::Integrity)?;
        let target = message[112..].try_into().map_err(|_| Fault::Integrity)?;
        if staged == target || [staged, target].contains(&[0; 32]) {
            return Err(Fault::Integrity);
        }
        Ok((staged, target))
    }

    fn id(self) -> [u8; 32] {
        let mut id = [0; 32];
        id[..16].copy_from_slice(&self.site);
        id[16..].copy_from_slice(&self.operation);
        id
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRetention {
    mount: MountConfig,
    stage: TrustStage,
}

impl TrustRetention {
    pub fn retain(&self, message: &[u8], signer: &Ed25519KeyPair) -> Result<[u8; 64]> {
        self.stage.check(message)?;
        let storage: Mount = self.mount.clone().into();
        storage
            .retain_record(DOMAIN, &self.stage.id(), message)
            .map_err(provider_fault)?;
        let signature = signer.sign(&[DOMAIN, message].concat());
        storage
            .retain_record(
                b"trust-stage-signature",
                &self.stage.id(),
                signature.as_ref(),
            )
            .map_err(provider_fault)?;
        let public = signer
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Fault::Integrity)?;
        let (_, _, retained) = self.receipt(public)?;
        Ok(retained)
    }

    pub fn receipt(&self, public: Digest) -> Result<(Digest, Digest, [u8; 64])> {
        let storage: Mount = self.mount.clone().into();
        let read = |domain: &[u8]| {
            storage
                .retained_record(domain, &self.stage.id())
                .map_err(provider_fault)?
                .ok_or(Fault::Integrity)
        };
        let message = read(DOMAIN)?;
        let (staged, target) = self.stage.check(&message)?;
        let signature = read(b"trust-stage-signature")?;
        pilot::verified(&public, DOMAIN, &message, &signature).ok_or(Fault::Forbidden)?;
        Ok((
            staged,
            target,
            signature.try_into().map_err(|_| Fault::Integrity)?,
        ))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receiver {
    uid: u32,
    public: Digest,
    operation: [u8; 16],
}

impl Receiver {
    pub(super) async fn confirm(
        &self,
        job: &super::TrustJob,
        revision: u64,
        staged: Digest,
        target: Digest,
        access: &impl Access,
    ) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if [0, rustix::process::geteuid().as_raw()].contains(&self.uid)
            || [job.endpoint.public, [0; 32]].contains(&self.public)
        {
            return Err(Fault::Forbidden);
        }
        let stage = TrustStage {
            site: job.endpoint.site,
            operation: self.operation,
            revision,
            inventory_version: job.inventory_version,
            policy: job.policy,
        };
        let message = [stage.prefix()?.as_slice(), &staged, &target].concat();
        stage.check(&message)?;
        let unavailable = |_: std::io::Error| Fault::Authority;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut socket = tokio::net::UnixStream::connect("/run/rsim/control/trust.sock")
                .await
                .map_err(unavailable)?;
            if socket.peer_cred().map_err(unavailable)?.uid() != self.uid {
                return Err(Fault::Forbidden);
            }
            let frame = [(MESSAGE as u32).to_be_bytes().as_slice(), &message].concat();
            access.check().map_err(store_fault)?;
            socket.write_all(&frame).await.map_err(unavailable)?;
            let mut ack = [0; 68];
            socket.read_exact(&mut ack).await.map_err(unavailable)?;
            if ack[..4] != 64u32.to_be_bytes() {
                return Err(Fault::Integrity);
            }
            pilot::verified(&self.public, DOMAIN, &message, &ack[4..]).ok_or(Fault::Forbidden)?;
            access.check().map_err(store_fault)
        })
        .await
        .map_err(|_| Fault::Authority)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_retained_candidate_has_a_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let mount = crate::custody::fixture_mount(dir.path().into());
        let stage = TrustStage {
            site: [1; 16],
            operation: [2; 16],
            revision: 1,
            inventory_version: 1,
            policy: [3; 32],
        };
        let retention = TrustRetention {
            mount: mount.into(),
            stage,
        };
        let signer = Ed25519KeyPair::from_seed_unchecked(&[4; 32]).unwrap();
        let public = signer.public_key().as_ref().try_into().unwrap();
        let mut message = stage.prefix().unwrap();
        message.extend([5; 32]);
        message.extend([6; 32]);
        assert!(retention.receipt(public).is_err());
        let receipt = retention.retain(&message, &signer).unwrap();
        assert_eq!(receipt, retention.retain(&message, &signer).unwrap());
        assert_eq!(
            retention.receipt(public).unwrap(),
            ([5; 32], [6; 32], receipt)
        );
        assert!(retention.receipt([8; 32]).is_err());
        message[143] = 7;
        assert!(retention.retain(&message, &signer).is_err());
        message[15] = 9;
        assert!(retention.retain(&message, &signer).is_err());
    }
}
