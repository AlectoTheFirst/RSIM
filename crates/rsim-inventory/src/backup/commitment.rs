//! The independent receipt device keeps the commitments required to authorize
//! an import before any key is released. The encrypted manifest remains authoritative.
use super::*;
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

#[derive(serde::Serialize)]
pub struct RecoveryInfo {
    pub marker: Digest,
    pub dump: Digest,
    pub length: u64,
}

impl RecoveryInfo {
    fn message(site: [u8; 16], sequence: u64, set: Digest, graph: Digest, body: &[u8]) -> Vec<u8> {
        [
            b"rsim.backup.import.v1\0".as_slice(),
            &site,
            &sequence.to_be_bytes(),
            &set,
            &graph,
            body,
        ]
        .concat()
    }

    pub(super) fn sign(
        manifest: &Manifest,
        set: Digest,
        sign: impl FnOnce(&[u8]) -> Result<[u8; 64]>,
    ) -> Result<Vec<u8>> {
        let mut bytes = [
            manifest.marker.as_slice(),
            &manifest.dump_digest,
            &manifest.dump_length.to_be_bytes(),
        ]
        .concat();
        let data = Self::message(
            manifest.installation,
            manifest.sequence,
            set,
            manifest.graph,
            &bytes,
        );
        bytes.extend_from_slice(&sign(&data)?);
        Ok(bytes)
    }

    pub(super) fn verify(
        bytes: &[u8],
        signer: Digest,
        site: [u8; 16],
        sequence: u64,
        set: Digest,
        graph: Digest,
    ) -> Result<Self> {
        if bytes.len() != 136 {
            return Err(Fault::Integrity);
        }
        let (body, signature) = bytes.split_at(72);
        let message = Self::message(site, sequence, set, graph, body);
        UnparsedPublicKey::new(&ED25519, signer)
            .verify(&message, signature)
            .map_err(invalid)?;
        let info = Self {
            marker: body[..32].try_into().map_err(invalid)?,
            dump: body[32..64].try_into().map_err(invalid)?,
            length: u64::from_be_bytes(body[64..].try_into().map_err(invalid)?),
        };
        if info.length < 5 || [info.marker, info.dump].contains(&[0; 32]) {
            return Err(Fault::Integrity);
        }
        Ok(info)
    }
}
