use super::*;
use rsim_store::codec::Descriptor;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: [u8; 32],
    version: u64,
    recipient: [u8; 16],
    purpose: u8,
    receipt: [u8; 32],
}

/// The administrator receives a verifier and signed roots, never a graph opener.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    initial: Vec<u8>,
    owner: [u8; 32],
    verifier: [u8; 32],
    descriptor: Vec<u8>,
    registry: Vec<u8>,
    publication_key: [u8; 32],
    registry_key: [u8; 32],
    index: [u8; 32],
    activity: i64,
    denial: i64,
    keys: Vec<Entry>,
}
impl Installation {
    pub fn packet(&self) -> Packet {
        Packet {
            initial: crate::authority::initial_record(self.initial),
            owner: self.owner,
            verifier: proof(&self.initial.installation.0, self.credential.expose()),
            descriptor: self.graph.descriptor_bytes().to_vec(),
            registry: self.graph.registry_bytes().to_vec(),
            publication_key: self.graph.trust().publication_key,
            registry_key: self.graph.trust().registry_key,
            index: self.graph.descriptor().record().index.digest,
            activity: self.activity,
            denial: self.denial,
            keys: self
                .keys
                .iter()
                .map(|k| Entry {
                    id: k.key.id,
                    version: k.key.version,
                    recipient: k.key.recipient.0,
                    purpose: k.key.purpose as u8,
                    receipt: k.receipt.0,
                })
                .collect(),
        }
    }
    pub fn into_credential(self) -> Secret {
        self.credential
    }
}

impl Packet {
    pub fn validate(&self) -> Result<AuthorityTuple> {
        let t = crate::authority::decode_initial(&self.initial)?;
        if self.keys.is_empty()
            || self.keys.len() > 256
            || t.recovery_epoch != 1
            || t.writer_epoch != 1
            || t.state != State::Enrolling
            || t.enrollment_closed
            || t.authorization.revision != 0
            || t.publication.revision != 0
            || t.registry_revision != 1
            || t.trust_revision != 0
            || t.policy_version != 1
            || t.schema_version != crate::schema_version()
            || self.activity < 2
            || self.denial < 1
            || [
                self.owner,
                self.verifier,
                self.registry_key,
                self.publication_key,
            ]
            .contains(&[0; 32])
            || self.registry_key == self.publication_key
            || [self.registry_key, self.publication_key].contains(&self.owner)
        {
            return Err(Error::Integrity);
        }
        let signed = Descriptor::verify(
            &self.descriptor,
            &self.publication_key,
            t.installation.0,
            0,
            t.publication.digest.0,
        )
        .map_err(|_| Error::Integrity)?;
        signed
            .verify_registry(&self.registry, &self.registry_key)
            .map_err(|_| Error::Integrity)?;
        let d = signed.record();
        if d.index.digest != self.index
            || d.snapshot.is_some()
            || d.parent.is_some()
            || d.recovery_epoch != 1
            || d.writer_epoch != 1
            || d.registry_revision != 1
        {
            return Err(Error::Integrity);
        }
        let mut keys = Vec::new();
        let mut unique = std::collections::BTreeSet::new();
        for k in &self.keys {
            if k.id == [0; 32]
                || k.recipient == [0; 16]
                || k.receipt == [0; 32]
                || !(1..=16).contains(&k.purpose)
                || k.version == 0
                || k.version > i64::MAX as u64
                || !unique.insert((k.id, k.version))
            {
                return Err(Error::Integrity);
            }
            keys.extend(k.id);
            keys.extend(k.version.to_be_bytes());
            keys.extend(k.recipient);
            keys.push(k.purpose);
            keys.extend(k.receipt);
        }
        let digest = hash(&[
            b"rsim.install.v2\0",
            &t.installation.0,
            &t.primary.0,
            &t.writer.0,
            &self.owner,
            &self.activity.to_be_bytes(),
            &self.denial.to_be_bytes(),
            &t.publication.digest.0,
            &self.verifier,
            &keys,
        ]);
        if t.authorization.digest.0 != digest {
            return Err(Error::Integrity);
        }
        Ok(t)
    }
    pub async fn commit(&self, admin: &Db, journal: &Journal) -> Result<()> {
        let t = self.validate()?;
        let verified = journal.verify_authority(t, InstanceId(random()?), InstanceId(random()?))?;
        if verified.namespace() != Namespace::Live || journal.checkpoint().revision != 1 {
            return Err(Error::Authority);
        }
        let ids: Vec<&[u8]> = self.keys.iter().map(|k| &k.id[..]).collect();
        let versions: Vec<i64> = self.keys.iter().map(|k| k.version as i64).collect();
        let purposes: Vec<i32> = self.keys.iter().map(|k| k.purpose as i32).collect();
        let recipients: Vec<&[u8]> = self.keys.iter().map(|k| &k.recipient[..]).collect();
        let receipts: Vec<&[u8]> = self.keys.iter().map(|k| &k.receipt[..]).collect();
        let mut client = connect(admin).await?;
        let tx = bounded(&mut client).await?;
        tx.query_one(
            "SELECT public.provision_site($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
            &[
                &&t.installation.0[..],
                &&t.primary.0[..],
                &&t.writer.0[..],
                &&self.verifier[..],
                &&t.authorization.digest.0[..],
                &&self.owner[..],
                &self.descriptor,
                &self.registry,
                &&self.index[..],
                &self.activity,
                &self.denial,
                &ids,
                &versions,
                &purposes,
                &recipients,
                &receipts,
            ],
        )
        .await
        .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        let fresh = connect(admin).await?;
        let (actual, _) = read(&fresh, t).await?;
        journal.verify_authority(actual, InstanceId(random()?), InstanceId(random()?))?;
        Ok(())
    }
}
