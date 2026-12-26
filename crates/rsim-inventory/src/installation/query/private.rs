//! The server stores only ciphertext and a scope-specific keyed index.
//! Neither a query digest nor a database lookup alone authorizes a replay.
use super::*;
use aws_lc_rs::hmac;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct ReferenceKey(Zeroizing<[u8; 32]>);

pub(super) fn mac(key: &[u8], data: &[&[u8]]) -> [u8; 32] {
    let mut ctx = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key));
    for part in data {
        ctx.update(part);
    }
    let mut output = [0; 32];
    output.copy_from_slice(ctx.sign().as_ref());
    output
}

impl ReferenceKey {
    pub fn derive(source: &[u8; 32]) -> Self {
        Self(Zeroizing::new(mac(
            source,
            &[b"rsim.private.reference.v1\0"],
        )))
    }
    fn lookup(&self, owner: &[u8], plain: &[u8]) -> [u8; 32] {
        mac(self.0.as_ref(), &[b"lookup\0", owner, plain])
    }
    fn cipher(&self, owner: &[u8]) -> XChaCha20Poly1305 {
        let key = Zeroizing::new(mac(self.0.as_ref(), &[b"arguments\0", owner]));
        XChaCha20Poly1305::new((&*key).into())
    }
    fn aad(owner: &[u8], id: &[u8], time: SystemTime) -> Result<Vec<u8>> {
        let us = u64::try_from(time.duration_since(UNIX_EPOCH).map_err(lost)?.as_micros())
            .map_err(lost)?;
        Ok([owner, id, &us.to_be_bytes()].concat())
    }
    fn seal(
        &self,
        owner: &[u8],
        id: &[u8],
        time: SystemTime,
        plain: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let nonce = random::<24>()?;
        let aad = Self::aad(owner, id, time)?;
        let mut bytes = self
            .cipher(owner)
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Integrity)?;
        let mut envelope = nonce.to_vec();
        envelope.extend_from_slice(&bytes.split_off(plain.len()));
        Ok((bytes, envelope))
    }
    fn open(
        &self,
        owner: &[u8],
        id: &[u8],
        time: SystemTime,
        mut cipher: Vec<u8>,
        seal: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if seal.len() != 40 || id.len() != 24 || cipher.is_empty() || cipher.len() > 1_048_576 {
            return Err(Error::Integrity);
        }
        let aad = Self::aad(owner, id, time)?;
        let (nonce, tag) = seal.split_at(24);
        cipher.extend_from_slice(tag);
        let nonce: &[u8; 24] = nonce.try_into().map_err(lost)?;
        self.cipher(owner)
            .decrypt(
                nonce.into(),
                Payload {
                    msg: &cipher,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::Integrity)
    }
}

struct Link<'a> {
    permit: &'a QueryPermit,
    encoded: &'a str,
    owner: Vec<u8>,
}
struct Item<'a> {
    id: &'a [u8],
    bytes: &'a [u8],
    seal: &'a [u8],
    time: SystemTime,
}
impl<'a> Link<'a> {
    fn new(permit: &'a QueryPermit, encoded: &'a str) -> Result<Self> {
        let site = permit.lease.tuple();
        let identity = permit.identity();
        if !identity.has("rsim.twin.query") || !permit.target().references() {
            return Err(Error::Forbidden);
        }
        let owner = [
            &site.installation.0[..],
            &site.recovery_epoch.to_be_bytes(),
            &identity.subject,
            &[u8::from(identity.delegation.is_some())],
            &identity.delegation.unwrap_or_default(),
        ]
        .concat();
        Ok(Self {
            permit,
            encoded,
            owner,
        })
    }
    async fn row(
        &self,
        tx: &Transaction<'_>,
        id: Option<&[u8]>,
        lookup: Option<&[u8]>,
        insert: Option<Item<'_>>,
    ) -> Result<Option<tokio_postgres::Row>> {
        let p = self.permit;
        let l = p.lease();
        p.check()?;
        let reservation = p.receipt.reservation().ok_or(Error::Audit)?.operation();
        let row = tx
            .query_opt(
                "SELECT * FROM public.private_reference($1::text::public.installation,
            $2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
                &[
                    &self.encoded,
                    &&l.lease_id()[..],
                    &&l.instance().0[..],
                    &&l.boot().0[..],
                    &&l.key().id[..],
                    &(l.key().version as i64),
                    &&p.verifier[..],
                    &i32::from(p.target.action as u16),
                    &&reservation.0[..],
                    &insert.as_ref().map(|x| x.id).or(id),
                    &lookup,
                    &insert.as_ref().map(|x| x.bytes),
                    &insert.as_ref().map(|x| x.seal),
                    &insert.as_ref().map(|x| x.time),
                ],
            )
            .await
            .map_err(lost)?;
        p.check()?;
        Ok(row)
    }
    fn decrypt(&self, key: &ReferenceKey, row: &tokio_postgres::Row) -> Result<Zeroizing<Vec<u8>>> {
        key.open(
            &self.owner,
            row.try_get(0).map_err(lost)?,
            row.try_get(3).map_err(lost)?,
            row.try_get(1).map_err(lost)?,
            row.try_get(2).map_err(lost)?,
        )
    }
}

impl QueryPermit {
    pub(super) async fn link_connection(&self) -> Result<(Client, String)> {
        self.check()?;
        let client = connect(&self.db).await?;
        let expected = self.lease.tuple();
        let (active, encoded) = read(&client, expected).await?;
        if expected != active {
            return Err(Error::Authority);
        }
        Ok((client, encoded))
    }

    /// The caller normalizes arguments without the selected snapshot.
    pub async fn remember(&self, key: &ReferenceKey, plain: &[u8]) -> Result<String> {
        if !self
            .target
            .requirements()
            .is_some_and(|r| r.policy.resource == policy::Resource::Query)
        {
            return Err(Error::Forbidden);
        }
        if plain.is_empty() || plain.len() > 1_048_576 {
            return Err(Error::Oversize);
        }
        let (mut client, encoded) = self.link_connection().await?;
        let link = Link::new(self, &encoded)?;
        let tx = bounded(&mut client).await?;
        let lookup = key.lookup(&link.owner, plain);
        let row = link
            .row(&tx, None, Some(&lookup), None)
            .await?
            .ok_or(Error::Integrity)?;
        let id = if let Some(found) = row.try_get::<_, Option<&[u8]>>(0).map_err(lost)? {
            if link.decrypt(key, &row)?.as_slice() != plain {
                return Err(Error::Integrity);
            }
            URL.encode(found)
        } else {
            let time = row.try_get(3).map_err(lost)?;
            let id = random::<24>()?;
            let (bytes, seal) = key.seal(&link.owner, &id, time, plain)?;
            let item = Item {
                id: &id,
                bytes: &bytes,
                seal: &seal,
                time,
            };
            let saved = link
                .row(&tx, None, Some(&lookup), Some(item))
                .await?
                .ok_or(Error::Integrity)?;
            if saved.try_get::<_, &[u8]>(0).map_err(lost)? != id {
                return Err(Error::Integrity);
            }
            URL.encode(id)
        };
        self.check()?;
        tx.commit().await.map_err(lost)?;
        self.check()?;
        Ok(id)
    }

    /// Malformed, expired, evicted, missing and out-of-scope requests have
    /// the same lookup path and public error. Never decode a legacy link.
    pub async fn recall(&self, key: &ReferenceKey, reference: &str) -> Result<Zeroizing<Vec<u8>>> {
        let (mut client, encoded) = self.link_connection().await?;
        let link = Link::new(self, &encoded)?;
        let mut id = [0; 24];
        let valid = reference.len() == 32
            && URL.decode_slice(reference, &mut id) == Ok(24)
            && URL.encode(id) == reference;
        if !valid {
            id.fill(0);
        }
        let tx = bounded(&mut client).await?;
        let row = link.row(&tx, Some(&id), None, None).await?;
        tx.commit().await.map_err(lost)?;
        self.check()?;
        let row = row.filter(|_| valid).ok_or(Error::PrivateMiss)?;
        let bytes = link.decrypt(key, &row)?;
        self.check()?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_arguments_are_private_and_bound() {
        let key = ReferenceKey::derive(&[1; 32]);
        let now = SystemTime::now();
        let input = b"{\"dst\":\"192.0.2.22\"}";
        let id = [2; 24];
        let (body, seal) = key.seal(b"one", &id, now, input).unwrap();
        assert_ne!(body, input);
        assert_eq!(body.len(), input.len());
        assert_eq!(seal.len(), 40);
        assert_eq!(
            &**key.open(b"one", &id, now, body.clone(), &seal).unwrap(),
            input
        );
        assert_ne!(key.lookup(b"one", input), key.lookup(b"two", input));
        for (owner, reference, time) in [
            (b"two", [2; 24], now),
            (b"one", [3; 24], now),
            (b"one", id, now + Duration::from_secs(1)),
        ] {
            assert!(
                key.open(owner, &reference, time, body.clone(), &seal)
                    .is_err()
            );
        }
    }
}
