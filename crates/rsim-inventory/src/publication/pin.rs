//! A pin protects one authenticated graph from pruning. The database holds
//! the graph lock through selection, signature verification and pin commit.

use crate::Db;
use crate::custody::Purpose;
use crate::db::witness::{connect, read};
use crate::lease::Lease;
use crate::security::{AuthorityTuple, Fault, Position, State};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rsim_store::codec::{Descriptor, Registry, Verified};
use rsim_store::immutable::Trust;
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::time::timeout;

type Result<T> = std::result::Result<T, Fault>;

const LIMITS: &str = "SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='1500ms';
    SET LOCAL transaction_timeout='2s'; SET LOCAL synchronous_commit=on";
const MAX_ANCESTORS: u64 = 128;
const TIMEOUT: Duration = Duration::from_secs(5);

fn unavailable<T>(_: T) -> Fault {
    Fault::Authority
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinKind {
    Read,
    Build,
    Publish,
    Rotation,
    Backup,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Selector {
    Current,
    Retained(Position),
}

impl PinKind {
    fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Build => "build",
            Self::Publish => "publish",
            Self::Rotation => "rotation",
            Self::Backup => "backup",
        }
    }

    fn accepts(self, service: &str, purpose: Purpose) -> bool {
        matches!(
            (self, service, purpose),
            (Self::Read | Self::Build, "rsim_api", Purpose::Store)
                | (Self::Read | Self::Publish, "rsim_collector", Purpose::Store)
                | (Self::Rotation, "rsim_rotation", Purpose::Store)
                | (Self::Backup, "rsim_backup", Purpose::Backup)
        )
    }
}

impl Selector {
    fn select(self, kind: PinKind, head: Position) -> Result<Position> {
        match self {
            Self::Current => Ok(head),
            Self::Retained(_) if matches!(kind, PinKind::Publish | PinKind::Rotation) => {
                Err(Fault::Forbidden)
            }
            Self::Retained(pos) if pos.digest.0 == [0; 32] || pos.revision >= head.revision => {
                Err(Fault::Integrity)
            }
            Self::Retained(pos) if head.revision - pos.revision > MAX_ANCESTORS => {
                Err(Fault::Oversize)
            }
            Self::Retained(pos) => Ok(pos),
        }
    }
}

struct Release {
    db: Db,
    site: [u8; 16],
    holder: [u8; 16],
    id: [u8; 16],
    runtime: Handle,
}

impl Release {
    async fn run(self) -> Result<()> {
        timeout(TIMEOUT, async {
            let mut client = connect(&self.db).await?;
            let tx = client.transaction().await.map_err(unavailable)?;
            tx.batch_execute(LIMITS).await.map_err(unavailable)?;
            tx.query_one(
                "SELECT public.release_read_pin($1,$2,$3)",
                &[&&self.site[..], &&self.holder[..], &&self.id[..]],
            )
            .await
            .map_err(unavailable)?;
            tx.commit().await.map_err(unavailable)
        })
        .await
        .map_err(unavailable)?
    }
}

struct Pin {
    lease: Lease,
    id: [u8; 16],
    kind: PinKind,
    trust: Trust,
    descriptor: Verified<Descriptor>,
    registry: Verified<Registry>,
    release: Option<Release>,
}

impl Drop for Pin {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            // A shutdown or failed release leaves a durable pin for fenced reclamation.
            release.runtime.clone().spawn(release.run());
        }
    }
}

/// Clones share a single durable pin, including during builds and lazy reads.
#[derive(Clone)]
#[must_use]
pub struct PinnedGraph(Arc<Pin>);

impl PinnedGraph {
    pub fn lease(&self) -> &Lease {
        &self.0.lease
    }
    pub fn descriptor(&self) -> &Verified<Descriptor> {
        &self.0.descriptor
    }
    pub fn registry(&self) -> &Verified<Registry> {
        &self.0.registry
    }
    pub fn pin_id(&self) -> [u8; 16] {
        self.0.id
    }
    pub fn kind(&self) -> PinKind {
        self.0.kind
    }
    pub fn trust(&self) -> &Trust {
        &self.0.trust
    }

    /// The last owner awaits deletion. A backup keeps its pin across restarts
    /// until the backup controller retires the set.
    pub async fn release(self) -> Result<()> {
        if let Some(mut pin) = Arc::into_inner(self.0)
            && let Some(release) = pin.release.take()
        {
            release.run().await?;
        }
        Ok(())
    }
}

struct SignedRoots {
    descriptor: Verified<Descriptor>,
    registry: Verified<Registry>,
}

/// Verify from the witnessed tip down to the requested parent. A signed
/// descriptor on a different branch cannot satisfy this walk.
fn verify(
    trust: &Trust,
    primary: AuthorityTuple,
    selected: Position,
    successors: &[&[u8]],
    descriptor: &[u8],
    registry: &[u8],
) -> Result<SignedRoots> {
    let mut counter = primary.publication.revision;
    let mut digest = primary.publication.digest.0;
    if counter.checked_sub(selected.revision) != Some(successors.len() as u64)
        || trust.installation != primary.installation.0
        || trust.publication_key == trust.registry_key
    {
        return Err(Fault::Integrity);
    }
    let mut child: Option<Verified<Descriptor>> = None;
    let mut remaining = trust
        .max_bytes
        .checked_sub(registry.len())
        .ok_or(Fault::Oversize)?;
    for bytes in successors.iter().copied().chain([descriptor]) {
        remaining = remaining.checked_sub(bytes.len()).ok_or(Fault::Oversize)?;
        let verified = Descriptor::verify(
            bytes,
            &trust.publication_key,
            trust.installation,
            counter,
            digest,
        )
        .map_err(|_| Fault::Integrity)?;
        let record = verified.record();
        if let Some(newer) = &child {
            newer
                .record()
                .check_parent(&verified)
                .map_err(|_| Fault::Integrity)?;
        } else if record.recovery_epoch > primary.recovery_epoch
            || record.writer_epoch > primary.writer_epoch
            || record.registry_revision != primary.registry_revision
            || !matches!(
                (record.snapshot, primary.state),
                (None, State::Empty) | (Some(_), State::Serving)
            )
        {
            return Err(Fault::Integrity);
        }
        if counter == selected.revision {
            if verified.digest() != selected.digest.0 {
                return Err(Fault::Integrity);
            }
            let registry = verified
                .verify_registry(registry, &trust.registry_key)
                .map_err(|_| Fault::Integrity)?;
            return Ok(SignedRoots {
                descriptor: verified,
                registry,
            });
        }
        digest = record.parent.ok_or(Fault::Integrity)?;
        counter = counter.checked_sub(1).ok_or(Fault::Integrity)?;
        child = Some(verified);
    }
    Err(Fault::Integrity)
}

pub async fn pin_publication(
    db: &Db,
    lease: &Lease,
    kind: PinKind,
    selector: Selector,
    trust: Trust,
) -> Result<PinnedGraph> {
    let left = lease.remaining()?.min(TIMEOUT);
    let expected = lease.tuple();
    let key = lease.key();
    if !kind.accepts(lease.service(), key.purpose)
        || (matches!(kind, PinKind::Publish | PinKind::Rotation)
            && expected.writer != lease.instance())
        || trust.installation != expected.installation.0
    {
        return Err(Fault::Forbidden);
    }
    let selected = selector.select(kind, expected.publication)?;
    let mut id = [0; 16];
    SystemRandom::new().fill(&mut id).map_err(unavailable)?;
    let site = expected.installation.0;
    let holder = lease.instance().0;
    let issue = async {
        let mut client = connect(db).await?;
        lease.check()?;
        let (primary, encoded) = read(&client, expected).await?;
        lease.check()?;
        if primary != expected {
            return Err(Fault::Authority);
        }
        let tx = client.transaction().await.map_err(unavailable)?;
        tx.batch_execute(LIMITS).await.map_err(unavailable)?;
        lease.check()?;
        let descriptor = tx.query_one(
            "SELECT public.pin_publication($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            &[&encoded, &&lease.lease_id()[..], &&holder[..], &&lease.boot().0[..],
              &&key.id[..], &(key.version as i64), &&key.recipient.0[..], &&id[..],
              &&selected.digest.0[..], &kind.name()],
        ).await.map_err(unavailable)?;
        lease.check()?;
        let registry = tx
            .query_one(
                "SELECT public.pinned_registry($1,$2,$3)",
                &[&&site[..], &&holder[..], &&id[..]],
            )
            .await
            .map_err(unavailable)?;
        lease.check()?;
        let rows = if selected == primary.publication {
            Vec::new()
        } else {
            tx.query(
                "SELECT public.pinned_successors($1,$2,$3)",
                &[&&site[..], &&holder[..], &&id[..]],
            )
            .await
            .map_err(unavailable)?
        };
        lease.check()?;
        let successors = rows
            .iter()
            .map(|row| row.try_get::<_, &[u8]>(0).map_err(unavailable))
            .collect::<Result<Vec<_>>>()?;
        let roots = verify(
            &trust,
            primary,
            selected,
            &successors,
            descriptor.try_get(0).map_err(unavailable)?,
            registry.try_get(0).map_err(unavailable)?,
        )?;
        lease.check()?;
        tx.commit().await.map_err(unavailable)?;
        lease.record_commit();
        let graph = PinnedGraph(Arc::new(Pin {
            lease: lease.clone(),
            kind,
            id,
            trust,
            descriptor: roots.descriptor,
            registry: roots.registry,
            release: (kind != PinKind::Backup).then(|| Release {
                db: db.reopen(),
                site,
                holder,
                id,
                runtime: Handle::current(),
            }),
        }));
        lease.check()?;
        Ok(graph)
    };
    let result = tokio::select! {
        _ = lease.cancelled() => Err(Fault::Authority),
        result = timeout(left, issue) => result.unwrap_or(Err(Fault::Authority)),
    };
    if matches!(result, Err(Fault::Authority | Fault::Integrity)) {
        lease.cancel();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::{Digest, InstallationId, InstanceId};
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use rsim_store::codec::{self, Reference, Snapshot, sha256};

    fn reference(purpose: codec::Purpose, byte: u8) -> Reference {
        Reference {
            purpose,
            object: [byte; 32],
            length: 256,
            digest: [byte + 1; 32],
            wrap_version: 1,
            wrap_digest: [byte + 2; 32],
        }
    }

    fn sign(key: &Ed25519KeyPair) -> impl FnOnce(&[u8]) -> codec::Result<[u8; 64]> + '_ {
        |message| Ok(key.sign(message).as_ref().try_into().unwrap())
    }

    #[test]
    fn retained_descriptors_require_a_signed_path_from_the_witnessed_head() {
        let publisher = Ed25519KeyPair::generate().unwrap();
        let registrar = Ed25519KeyPair::generate().unwrap();
        let installation = [1; 16];
        let trust = Trust {
            installation,
            publication_key: publisher.public_key().as_ref().try_into().unwrap(),
            registry_key: registrar.public_key().as_ref().try_into().unwrap(),
            max_objects: 128,
            max_bytes: 4096,
        };
        let registry = Registry {
            installation,
            revision: 1,
            root: reference(codec::Purpose::RegistryPage, 5),
        }
        .sign(sign(&registrar))
        .unwrap();
        let genesis = Descriptor {
            installation,
            counter: 0,
            parent: None,
            recovery_epoch: 1,
            writer_epoch: 1,
            snapshot: None,
            inventory_version: 4,
            registry_revision: 1,
            registry_digest: sha256(&registry),
            index: reference(codec::Purpose::IndexPage, 6),
        };
        let empty = genesis.sign(sign(&publisher)).unwrap();
        let current = Descriptor {
            counter: 1,
            parent: Some(sha256(&empty)),
            snapshot: Some(Snapshot {
                cycle: 0,
                time_ms: 1000,
                inventory_version: 4,
                checkpoint: true,
            }),
            ..genesis
        }
        .sign(sign(&publisher))
        .unwrap();
        let retained = Position {
            revision: 0,
            digest: Digest(sha256(&empty)),
        };
        let primary = AuthorityTuple {
            installation: InstallationId(installation),
            primary: InstanceId([2; 16]),
            writer: InstanceId([3; 16]),
            recovery_epoch: 1,
            writer_epoch: 2,
            state: State::Serving,
            enrollment_closed: true,
            authorization: Position {
                revision: 1,
                digest: Digest([7; 32]),
            },
            publication: Position {
                revision: 1,
                digest: Digest(sha256(&current)),
            },
            registry_revision: 1,
            trust_revision: 1,
            schema_version: 1,
            policy_version: 1,
        };
        let latest = verify(
            &trust,
            primary,
            primary.publication,
            &[],
            &current,
            &registry,
        )
        .unwrap();
        assert_eq!(latest.descriptor.record().snapshot.unwrap().cycle, 0);
        let old = verify(&trust, primary, retained, &[&current], &empty, &registry).unwrap();
        assert!(old.descriptor.record().snapshot.is_none());
        assert_eq!(old.registry.digest(), sha256(&registry));
        assert!(verify(&trust, primary, retained, &[], &empty, &registry).is_err());
        let fork = Descriptor {
            index: reference(codec::Purpose::IndexPage, 9),
            ..genesis
        }
        .sign(sign(&publisher))
        .unwrap();
        let other = Position {
            revision: 0,
            digest: Digest(sha256(&fork)),
        };
        assert!(verify(&trust, primary, other, &[&current], &fork, &registry).is_err());
        let wrong = Trust {
            registry_key: Ed25519KeyPair::generate()
                .unwrap()
                .public_key()
                .as_ref()
                .try_into()
                .unwrap(),
            ..trust
        };
        assert!(verify(&wrong, primary, retained, &[&current], &empty, &registry).is_err());
        let rotated = AuthorityTuple {
            registry_revision: 2,
            ..primary
        };
        assert!(verify(&trust, rotated, retained, &[&current], &empty, &registry).is_err());
        let truncated = &registry[..registry.len() - 1];
        assert!(verify(&trust, primary, retained, &[&current], &empty, truncated).is_err());
    }

    #[test]
    fn backup_grants_cannot_read_and_writers_cannot_choose_a_retained_parent() {
        assert!(PinKind::Backup.accepts("rsim_backup", Purpose::Backup));
        assert!(!PinKind::Backup.accepts("rsim_backup", Purpose::Store));
        assert!(!PinKind::Read.accepts("rsim_backup", Purpose::Backup));
        assert!(PinKind::Publish.accepts("rsim_collector", Purpose::Store));
        assert!(!PinKind::Publish.accepts("rsim_api", Purpose::Store));
        let current = Position {
            revision: 2,
            digest: Digest([3; 32]),
        };
        let old = Position {
            revision: 1,
            digest: Digest([4; 32]),
        };
        assert!(
            Selector::Retained(old)
                .select(PinKind::Read, current)
                .is_ok()
        );
        assert!(Selector::Current.select(PinKind::Publish, current).is_ok());
        for kind in [PinKind::Publish, PinKind::Rotation] {
            assert!(Selector::Retained(old).select(kind, current).is_err());
        }
    }
}
