//! Provider-neutral handoff. A provider can supply wrap/unwrap without
//! acquiring a signing key. Production configuration remains file-only.
use super::*;
use crate::{
    custody::{Pin, Status, lifecycle::Survey},
    security::OperationId,
};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub survey: Survey,
    pub retirement: Option<[u8; 32]>,
}

pub struct Transition {
    source: Pin,
    destination: Pin,
    progress: Checkpoints,
    direction: [u8; 32],
}

impl Transition {
    pub fn begin(
        source: Pin,
        destination: Pin,
        review: &Survey,
        progress: Checkpoints,
    ) -> Result<Self> {
        if source.key.installation != destination.key.installation
            || source.key.installation.0 != review.site
            || source.key.purpose != Purpose::Store
            || destination.key.purpose != Purpose::Store
            || source.key.recipient != destination.key.recipient
            || destination.key.version <= source.key.version
            || source.fingerprint == destination.fingerprint
        {
            return Err(Fault::Forbidden);
        }
        let from = review.exact(source).map_err(provider_fault)?;
        let to = review.exact(destination).map_err(provider_fault)?;
        review
            .report(None)
            .map_err(provider_fault)?
            .recovery_ready()
            .map_err(provider_fault)?;
        if !matches!(from.status, Status::ReadOnly | Status::Active)
            || to.status != Status::Active
            || to.escrow.is_none()
            || from.escrow.is_none()
        {
            return Err(Fault::Forbidden);
        }
        let direction = sha256(
            &[
                b"rsim.provider.handoff.v1\0".as_slice(),
                &source.fingerprint.0,
                &destination.fingerprint.0,
                &sha256(&serde_json::to_vec(review).map_err(lost)?),
            ]
            .concat(),
        );
        Ok(Self {
            source,
            destination,
            progress,
            direction,
        })
    }

    pub(crate) fn replacement(&self, provider: &dyn Provider, id: [u8; 32]) -> Result<KeyMaterial> {
        if id == [0; 32] {
            return Err(Fault::Forbidden);
        }
        let binding = Binding {
            object: id,
            version: 1,
        };
        let label = sha256(&[self.direction.as_slice(), b"generation", &id].concat());
        let key = self.destination.key;
        provider.validate(key).map_err(provider_fault)?;
        let envelope = self.progress.destination(label, || {
            let fresh = KeyMaterial::generate().map_err(provider_fault)?;
            provider.wrap(key, binding, &fresh).map_err(provider_fault)
        })?;
        provider
            .unwrap(key, binding, &envelope)
            .map_err(provider_fault)
    }

    pub(crate) fn move_wrap(
        &self,
        from: KeyRef,
        to: KeyRef,
        provider: &dyn Provider,
        old: &WrappedGeneration,
        binding: Binding,
        material: &KeyMaterial,
    ) -> Result<Vec<u8>> {
        if from != self.source.key
            || to != self.destination.key
            || old.key_id != from.id
            || old.key_version != from.version
            || old.recipient != from.recipient.0
            || old.generation == [0; 32]
            || binding.object == [0; 32]
            || binding.version != 1
        {
            return Err(Fault::Forbidden);
        }
        let label = sha256(
            &[
                self.direction.as_slice(),
                b"wrap",
                &old.generation,
                &sha256(&old.envelope),
                &binding.object,
            ]
            .concat(),
        );
        provider.validate(to).map_err(provider_fault)?;
        let envelope = self.progress.destination(label, || {
            provider.wrap(to, binding, material).map_err(provider_fault)
        })?;
        let saved = provider
            .unwrap(to, binding, &envelope)
            .map_err(provider_fault)?;
        if saved.with_bytes(|a| sha256(a)) != material.with_bytes(|b| sha256(b)) {
            return Err(Fault::Integrity);
        }
        Ok(envelope)
    }

    /// Never remove a source grant on the basis of staged wraps alone. Receipts
    /// must belong to this operation and the committed successor, with no live
    /// pin and a separate verified restore on destination material alone.
    pub fn source_retirement(
        &self,
        scan: &Dependencies,
        head: Digest,
        op: OperationId,
        expected_verifier: [u8; 32],
        proof: &ColdProof,
    ) -> Result<()> {
        for d in scan.dependencies(self.source.key)? {
            if matches!(d.medium, custody::Medium::Live | custody::Medium::Pin) {
                return Err(Fault::Forbidden);
            }
        }
        if !scan
            .dependencies(self.destination.key)?
            .any(|d| d.medium == custody::Medium::Live)
            || op.0 == [0; 16]
            || head.0 == [0; 32]
            || expected_verifier == [0; 32]
            || proof.head != head.0
            || proof.operation != op.0
            || proof.destination != self.destination.fingerprint.0
            || proof.source != self.source.fingerprint.0
            || proof.cold == proof.restored
            || [proof.cold, proof.restored, proof.source_offline].contains(&[0; 32])
        {
            return Err(Fault::Forbidden);
        }
        let body = [
            proof.operation.as_slice(),
            &proof.head,
            &proof.source,
            &proof.destination,
            &proof.cold,
            &proof.restored,
            &proof.source_offline,
        ]
        .concat();
        crate::pilot::verified(
            &expected_verifier,
            b"rsim.provider.retire.v1\0",
            &body,
            &proof.signature,
        )
        .ok_or(Fault::Forbidden)?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdProof {
    pub operation: [u8; 16],
    pub head: [u8; 32],
    pub source: [u8; 32],
    pub destination: [u8; 32],
    pub cold: [u8; 32],
    pub restored: [u8; 32],
    pub source_offline: [u8; 32],
    pub signature: Vec<u8>,
}
