//! Decoding the designated primary's installation row. The independent
//! witness must still authenticate the tuple before the caller can use it.

use super::{AuthorityTuple, Digest, Fault, InstallationId, InstanceId, Position, State};
use tokio_postgres::Row;

struct Record<'a> {
    installation: &'a [u8],
    primary: &'a [u8],
    writer: &'a [u8],
    recovery_epoch: i64,
    writer_epoch: i64,
    lifecycle: &'a str,
    enrollment_closed: bool,
    authorization_revision: i64,
    authorization_digest: &'a [u8],
    publication_counter: i64,
    publication_digest: &'a [u8],
    registry_revision: i64,
    trust_revision: i64,
    schema_version: i32,
    policy_version: i64,
}

fn counter(value: i64) -> Result<u64, Fault> {
    value.try_into().map_err(|_| Fault::Integrity)
}

fn fixed<const N: usize>(value: &[u8]) -> Result<[u8; N], Fault> {
    value.try_into().map_err(|_| Fault::Integrity)
}

impl Record<'_> {
    fn decode(
        &self,
        installation: InstallationId,
        primary: InstanceId,
        schema: u32,
    ) -> Result<AuthorityTuple, Fault> {
        if InstallationId(fixed(self.installation)?) != installation
            || InstanceId(fixed(self.primary)?) != primary
            || schema == 0
            || u32::try_from(self.schema_version) != Ok(schema)
        {
            return Err(Fault::Authority);
        }
        let state = match (self.lifecycle, self.enrollment_closed) {
            ("enrolling", false) => State::Enrolling,
            ("empty", true) => State::Empty,
            ("serving", true) => State::Serving,
            ("blocked", _) => State::Blocked,
            ("recovery", true) => State::Recovery,
            _ => return Err(Fault::Integrity),
        };
        Ok(AuthorityTuple {
            installation,
            primary,
            writer: InstanceId(fixed(self.writer)?),
            recovery_epoch: counter(self.recovery_epoch)?,
            writer_epoch: counter(self.writer_epoch)?,
            state,
            enrollment_closed: self.enrollment_closed,
            authorization: Position {
                revision: counter(self.authorization_revision)?,
                digest: Digest(fixed(self.authorization_digest)?),
            },
            publication: Position {
                revision: counter(self.publication_counter)?,
                digest: Digest(fixed(self.publication_digest)?),
            },
            registry_revision: counter(self.registry_revision)?,
            trust_revision: counter(self.trust_revision)?,
            schema_version: schema,
            policy_version: counter(self.policy_version)?,
        })
    }
}

/// A missing or ambiguous result cannot establish an installation.
/// The installation and primary identities come from independent configuration.
pub fn decode_primary(
    rows: &[Row],
    installation: InstallationId,
    primary: InstanceId,
    schema: u32,
) -> Result<AuthorityTuple, Fault> {
    let [row] = rows else {
        return Err(Fault::Authority);
    };
    let invalid = |_| Fault::Integrity;
    Record {
        installation: row.try_get("installation_id").map_err(invalid)?,
        primary: row.try_get("primary_id").map_err(invalid)?,
        writer: row.try_get("writer_id").map_err(invalid)?,
        recovery_epoch: row.try_get("recovery_epoch").map_err(invalid)?,
        writer_epoch: row.try_get("writer_epoch").map_err(invalid)?,
        lifecycle: row.try_get("lifecycle").map_err(invalid)?,
        enrollment_closed: row.try_get("enrollment_closed").map_err(invalid)?,
        authorization_revision: row.try_get("authorization_revision").map_err(invalid)?,
        authorization_digest: row.try_get("authorization_digest").map_err(invalid)?,
        publication_counter: row.try_get("publication_counter").map_err(invalid)?,
        publication_digest: row.try_get("publication_digest").map_err(invalid)?,
        registry_revision: row.try_get("registry_revision").map_err(invalid)?,
        trust_revision: row.try_get("trust_revision").map_err(invalid)?,
        schema_version: row.try_get("schema_version").map_err(invalid)?,
        policy_version: row.try_get("policy_version").map_err(invalid)?,
    }
    .decode(installation, primary, schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SITE: InstallationId = InstallationId([1; 16]);
    const PRIMARY: InstanceId = InstanceId([2; 16]);

    fn record() -> Record<'static> {
        Record {
            installation: &SITE.0,
            primary: &PRIMARY.0,
            writer: &[3; 16],
            recovery_epoch: 1,
            writer_epoch: 2,
            lifecycle: "empty",
            enrollment_closed: true,
            authorization_revision: 4,
            authorization_digest: &[4; 32],
            publication_counter: 0,
            publication_digest: &[5; 32],
            registry_revision: 6,
            trust_revision: 7,
            schema_version: 20,
            policy_version: 8,
        }
    }

    #[test]
    fn missing_or_foreign_state_cannot_trigger_setup() {
        assert!(matches!(
            decode_primary(&[], SITE, PRIMARY, 20),
            Err(Fault::Authority)
        ));
        assert!(matches!(
            record().decode(InstallationId([9; 16]), PRIMARY, 20),
            Err(Fault::Authority)
        ));
        assert!(matches!(
            record().decode(SITE, InstanceId([9; 16]), 20),
            Err(Fault::Authority)
        ));
        assert!(matches!(
            record().decode(SITE, PRIMARY, 21),
            Err(Fault::Authority)
        ));
        let row = record().decode(SITE, PRIMARY, 20).unwrap();
        assert_eq!(row.state, State::Empty);
        assert_eq!(row.publication.revision, 0);
        assert_eq!(row.authorization.revision, 4);
    }

    #[test]
    fn malformed_records_never_become_authority() {
        for row in [
            Record {
                lifecycle: "uninitialized",
                ..record()
            },
            Record {
                lifecycle: "enrolling",
                ..record()
            },
            Record {
                enrollment_closed: false,
                ..record()
            },
            Record {
                writer_epoch: -1,
                ..record()
            },
            Record {
                publication_counter: -1,
                ..record()
            },
            Record {
                authorization_digest: &[0; 31],
                ..record()
            },
            Record {
                publication_digest: &[0; 33],
                ..record()
            },
            Record {
                writer: &[0; 15],
                ..record()
            },
        ] {
            assert!(matches!(
                row.decode(SITE, PRIMARY, 20),
                Err(Fault::Integrity)
            ));
        }
    }
}
