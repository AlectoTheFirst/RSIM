//! Device-bound ES256 WebAuthn. Registration uses none attestation and
//! requires a UV assertion by the new key before the credential can be used.
//! The offline approver separately confirms custody of the backup device.
use super::{Error, Result, hash};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use ciborium::value::Value;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub client_data: String,
    pub attestation: String,
    pub confirm: Assertion,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    pub credential: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Factor {
    pub(super) id: String,
    pub(super) public_key: Vec<u8>,
    pub(super) count: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: bool,
    top_origin: Option<String>,
}

fn decode(text: &str, limit: usize) -> Result<Vec<u8>> {
    if text.is_empty() || text.len() > limit * 2 {
        return Err(Error::Forbidden);
    }
    let bytes = URL.decode(text).map_err(|_| Error::Forbidden)?;
    if bytes.len() > limit || URL.encode(&bytes) != text {
        return Err(Error::Forbidden);
    }
    Ok(bytes)
}

pub(super) fn rp(origin: &str) -> Result<&str> {
    let host = origin.strip_prefix("https://").ok_or(Error::Forbidden)?;
    let domain = match host.split_once(':') {
        Some((d, p))
            if p.parse::<u16>()
                .is_ok_and(|v| v > 0 && v != 443 && v.to_string() == p) =>
        {
            d
        }
        Some(_) => return Err(Error::Forbidden),
        None => host,
    };
    if domain.len() > 253
        || !domain.contains('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || s.bytes()
                    .any(|b| !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'-')
        })
    {
        return Err(Error::Forbidden);
    }
    Ok(domain)
}

fn client(data: &str, origin: &str, kind: &str, nonce: &[u8; 32]) -> Result<[u8; 32]> {
    let bytes = decode(data, 2048)?;
    let parsed: ClientData = serde_json::from_slice(&bytes).map_err(|_| Error::Forbidden)?;
    if parsed.kind != kind
        || parsed.origin != origin
        || parsed.cross_origin
        || parsed.top_origin.is_some()
        || parsed.challenge != URL.encode(nonce)
    {
        return Err(Error::Forbidden);
    }
    Ok(hash(&[&bytes]))
}

// Require UP and UV. Multi-device backup, extensions and reserved flags
// are outside the device-bound profile.
fn header(data: &[u8], origin: &str, registration: bool) -> Result<u32> {
    let flag = if registration { 0x45 } else { 0x05 };
    if data.len() < 37 || data[..32] != hash(&[rp(origin)?.as_bytes()]) || data[32] != flag {
        return Err(Error::Forbidden);
    }
    Ok(u32::from_be_bytes(
        data[33..37].try_into().map_err(|_| Error::Forbidden)?,
    ))
}

fn fields<const N: usize>(bytes: &[u8], names: [Value; N]) -> Result<[Value; N]> {
    let mut remaining = bytes;
    let Value::Map(mut pairs) = ciborium::de::from_reader_with_recursion_limit(&mut remaining, 8)
        .map_err(|_| Error::Forbidden)?
    else {
        return Err(Error::Forbidden);
    };
    if !remaining.is_empty() || pairs.len() != N {
        return Err(Error::Forbidden);
    }
    let mut result = std::array::from_fn(|_| Value::Null);
    for (i, key) in names.into_iter().enumerate() {
        let index = pairs
            .iter()
            .position(|(k, _)| *k == key)
            .ok_or(Error::Forbidden)?;
        result[i] = pairs.swap_remove(index).1;
    }
    Ok(result)
}

impl Registration {
    pub(super) fn validate(
        &self,
        origin: &str,
        nonce: &[u8; 32],
        user: &[u8; 16],
    ) -> Result<Factor> {
        client(&self.client_data, origin, "webauthn.create", nonce)?;
        let [fmt, stmt, data] = fields(
            &decode(&self.attestation, 4096)?,
            ["fmt".into(), "attStmt".into(), "authData".into()],
        )?;
        if fmt != Value::from("none") || stmt != Value::Map(Vec::new()) {
            return Err(Error::Forbidden);
        }
        let Value::Bytes(data) = data else {
            return Err(Error::Forbidden);
        };
        let count = header(&data, origin, true)?;
        if data.len() < 55 {
            return Err(Error::Forbidden);
        }
        let len = usize::from(u16::from_be_bytes([data[53], data[54]]));
        if !(1..=1023).contains(&len) || 55 + len >= data.len() {
            return Err(Error::Forbidden);
        }
        let id = URL.encode(&data[55..55 + len]);
        let [kind, alg, curve, x, y] = fields(
            &data[55 + len..],
            [1.into(), 3.into(), (-1).into(), (-2).into(), (-3).into()],
        )?;
        let (Value::Bytes(x), Value::Bytes(y)) = (x, y) else {
            return Err(Error::Forbidden);
        };
        if kind != Value::from(2)
            || alg != Value::from(-7)
            || curve != Value::from(1)
            || x.len() != 32
            || y.len() != 32
        {
            return Err(Error::Forbidden);
        }
        let public_key = [&[4u8][..], &x, &y].concat();
        let mut factor = Factor {
            id,
            public_key,
            count,
        };
        let confirm = hash(&[b"rsim.register.v1\0", nonce, &hash(&[&data])]);
        factor.advance(&self.confirm, origin, &confirm, user)?;
        Ok(factor)
    }
}

impl Factor {
    pub(super) fn advance(
        &mut self,
        input: &Assertion,
        origin: &str,
        nonce: &[u8; 32],
        subject: &[u8; 16],
    ) -> Result<()> {
        if input.credential != self.id
            || input
                .user_handle
                .as_ref()
                .is_some_and(|v| *v != URL.encode(subject))
        {
            return Err(Error::Forbidden);
        }
        let client_hash = client(&input.client_data, origin, "webauthn.get", nonce)?;
        let data = decode(&input.authenticator_data, 37)?;
        let count = header(&data, origin, false)?;
        if (count != 0 || self.count != 0) && count <= self.count {
            return Err(Error::Forbidden);
        }
        let message = [data.as_slice(), &client_hash].concat();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &self.public_key)
            .verify(&message, &decode(&input.signature, 80)?)
            .map_err(|_| Error::Forbidden)?;
        self.count = count;
        Ok(())
    }
}
