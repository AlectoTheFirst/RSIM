use super::*;
use rsim_contract::twin::snapshot_name;
use rsim_store::codec::{Purpose, Reference, Snapshot};

fn history(count: u64) -> impl DoubleEndedIterator<Item = (Snapshot, Reference)> {
    (0..count).map(|cycle| {
        (
            Snapshot {
                cycle,
                time_ms: 1000 * (cycle + 1),
                inventory_version: 1,
                checkpoint: cycle == 0,
            },
            Reference {
                purpose: if cycle == 0 {
                    Purpose::Checkpoint
                } else {
                    Purpose::SnapshotManifest
                },
                object: [cycle as u8 + 1; 32],
                digest: [cycle as u8 + 2; 32],
                length: 240,
                wrap_version: 1,
                wrap_digest: [cycle as u8 + 3; 32],
            },
        )
    })
}

#[test]
fn empty_and_single_snapshots_never_invent_a_previous_twin() {
    for count in 0..=1 {
        let slots = Slots::build(history(count), |snapshot| Ok(snapshot.cycle)).unwrap();
        let status = slots.status();
        assert_eq!(status.previous, None);
        assert!(!status.stale);
        if count == 0 {
            assert_eq!(status.current, None);
            assert!(matches!(slots.select(None), Err(Error::NoSnapshot)));
        } else {
            assert_eq!(status.current, Some(snapshot_name(1000)));
            assert_eq!(slots.select(None).unwrap().value, 0);
        }
    }
}

#[test]
fn a_newer_compile_failure_labels_only_the_revalidated_snapshot() {
    for failure in [LoadError::Capacity, LoadError::Compilation] {
        let mut order = Vec::new();
        let slots = Slots::build(history(3), |snapshot| {
            order.push(snapshot.cycle);
            if snapshot.cycle == 2 {
                Err(failure)
            } else {
                Ok(snapshot.cycle)
            }
        })
        .unwrap();
        assert_eq!(order, [1, 2]);
        let status = slots.status();
        assert_eq!(status.current, Some(snapshot_name(2000)));
        assert_eq!(status.newest, Some(snapshot_name(3000)));
        assert!(status.stale);
        assert_eq!(slots.select(None).unwrap().value, 1);
        assert!(matches!(
            slots.select(Some(&snapshot_name(3000))),
            Err(Error::Build)
        ));
    }
}

#[test]
fn failed_protected_reads_cannot_use_the_fallback() {
    for error in [
        immutable::Error::Integrity,
        immutable::Error::Authority,
        immutable::Error::Storage,
        immutable::Error::Conflict,
        immutable::Error::Limit,
    ] {
        let result = Slots::build(history(3), |snapshot| {
            if snapshot.cycle == 2 {
                Err(LoadError::Read(error))
            } else {
                Ok(snapshot.cycle)
            }
        });
        assert!(matches!(result, Err(Error::Service(_))));
    }
}
