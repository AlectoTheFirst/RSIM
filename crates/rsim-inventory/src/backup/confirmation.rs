//! A lost archive acknowledgement may be reconciled only against the original
//! export. Never take a second snapshot or create another pin on this path.
use super::{archive::CopyRecord, *};

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    pub(super) sequence: u64,
    pub(super) digest: Digest,
    pub(super) set: Vec<u8>,
    pub(super) escrow: Vec<u8>,
    pub(super) commitment: Vec<u8>,
}

impl Confirmation {
    fn authenticate(
        &self,
        target: &Target<'_>,
        lease: &Lease,
        pin: [u8; 16],
    ) -> Result<CopyRecord> {
        let signing = target.signing_lease;
        lease.check()?;
        signing.check()?;
        let head = lease.tuple();
        if lease.service() != "rsim_backup"
            || lease.key().purpose != custody::Purpose::Backup
            || signing.service() != lease.service()
            || signing.key().purpose != custody::Purpose::SetSignature
            || signing.tuple() != head
            || signing.instance() != lease.instance()
            || signing.boot() != lease.boot()
            || target.recipient.key().installation != head.installation
            || self.sequence == 0
            || pin == [0; 16]
        {
            return Err(Fault::Forbidden);
        }
        let trust = SetTrust {
            recipient: target.recipient,
            archive_key: target.archive_key,
            signing_key: signing.verification_key()?,
            digest: self.digest,
            sequence: self.sequence,
        };
        let receipt = Receipt {
            set: self.set.as_slice().try_into().map_err(invalid)?,
            escrow: self.escrow.as_slice().try_into().map_err(invalid)?,
        };
        let (_, proof) = Package::with_proof(target.store, &trust, &receipt)?;
        let info = RecoveryInfo::verify(
            &self.commitment,
            trust.signing_key,
            head.installation.0,
            self.sequence,
            self.digest,
            head.publication.digest.0,
        )?;
        signing.check()?;
        Ok(CopyRecord {
            pin,
            sequence: self.sequence.try_into().map_err(invalid)?,
            marker: info.marker,
            digest: self.digest,
            proof,
        })
    }

    /// The primary atomically matches the durable holder, sequence, pin,
    /// signed marker and copying state under the newly witnessed lease.
    pub async fn record(
        &self,
        db: &Db,
        target: &Target<'_>,
        lease: &Lease,
        pin: [u8; 16],
    ) -> Result<()> {
        self.authenticate(target, lease, pin)?
            .record(db, lease)
            .await
    }
}
