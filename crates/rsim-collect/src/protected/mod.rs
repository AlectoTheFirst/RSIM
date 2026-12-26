//! Direct collection into the pinned, immutable store.
//! Only a witnessed publication advances the scheduler.
use crate::{Capture, Device, Limits, PinKind, SectionSpec, TrustStore};
use rsim_inventory::security::Fault;
use rsim_store::{
    DeviceManifest, Hash, SectionStatus, TableRef,
    codec::{
        self, CapturePart, Descriptor, Digest, IndexEntry, IndexPage, Observation, Purpose,
        Reference, Scope, SectionEvidence, Snapshot, SnapshotGraph, device_key, sha256,
    },
    immutable::{self, Access, StagedGraph, Store, snapshot_key, table_key},
    parts::{InputRow, Writer},
};
use std::collections::{BTreeMap, BTreeSet};

mod assemble;
mod policy;
mod run;
#[cfg(test)]
mod tests;

pub use assemble::{Assembly, Config};
pub use policy::{Approval, Policy, Replacement, Rules};
pub use run::{Collection, Dispatch, PublicationTarget};

pub type Result<T> = std::result::Result<T, Fault>;

fn integrity<T>(_: T) -> Fault {
    Fault::Integrity
}
fn storage(error: immutable::Error) -> Fault {
    match error {
        immutable::Error::Authority => Fault::Authority,
        immutable::Error::Capacity => Fault::Limited,
        immutable::Error::Limit => Fault::Oversize,
        immutable::Error::Storage => Fault::ProviderUnavailable,
        _ => Fault::Integrity,
    }
}
fn table_error(error: rsim_store::parts::Error) -> Fault {
    storage(error.into())
}
