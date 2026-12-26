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

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn retained_confirmation_binds_the_original_copy() {
        let signer = Ed25519KeyPair::generate().unwrap();
        let key = signer.public_key().as_ref().try_into().unwrap();
        let site = [7; 16];
        let set = [6; 32];
        let graph = [5; 32];
        let mut signed = [[4; 32].as_slice(), &[3; 32], &4096u64.to_be_bytes()].concat();
        let signature = signer.sign(&RecoveryInfo::message(site, 1, set, graph, &signed));
        signed.extend_from_slice(signature.as_ref());
        let check = |raw: &[u8], site, seq, set, graph| {
            RecoveryInfo::verify(raw, key, site, seq, set, graph)
        };
        let info = check(&signed, site, 1, set, graph).unwrap();
        assert_eq!(
            (info.marker, info.dump, info.length),
            ([4; 32], [3; 32], 4096)
        );
        assert!(check(&signed[..72], site, 1, set, graph).is_err());
        assert!(check(&signed, [8; 16], 1, set, graph).is_err());
        assert!(check(&signed, site, 2, set, graph).is_err());
        assert!(check(&signed, site, 1, [9; 32], graph).is_err());
        assert!(check(&signed, site, 1, set, [9; 32]).is_err());
        for pos in [0, 32, 71, 72] {
            let mut changed = signed.clone();
            changed[pos] ^= 1;
            assert!(check(&changed, site, 1, set, graph).is_err());
        }
    }
}
