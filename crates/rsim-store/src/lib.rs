//! The snapshot store of rsim.
//!
//! The store encrypts raw sections, Parquet tables, device and snapshot
//! manifests, checkpoints and the current snapshot pointer. The writer
//! adds files and replaces `HEAD` on publication. The prune keeps the
//! newest snapshot, its history and the snapshots that readers hold.
//! It deletes the files that no kept snapshot names. Each snapshot has its
//! own second. The reader uses no clock and no randomness.
//!
//! ```text
//! store/
//!   blobs/<blob name>                encrypted raw section bytes
//!   devices/<manifest hash>          device manifests
//!   tables/<table>/<cycle>.parquet   rows of the devices that changed in the cycle
//!   snapshots/<cycle>                snapshot manifests
//!   pins/<cycle>                     lock files of held manifests replaced by checkpoints
//!   HEAD                             the newest cycle number or an empty store
//! ```

mod blob;
mod canonical;
mod encrypted_table;
mod envelope;
mod error;
mod hash;
mod key_files;
mod legacy;
#[cfg(test)]
mod legacy_tests;
mod manifest;
mod offline;
mod prune;
mod queued;
mod segments;
mod store;
mod table;
mod verify;

pub use canonical::{Format, canonical, change_hash, change_hash_kept, keep_only, strip_volatile};
pub use error::StoreError;
pub use hash::{Hash, Keys};
pub use manifest::{
    CHECKPOINT_INTERVAL, CaptureBgp, Class, DeviceManifest, HaSetting, HostKeyPin, SectionEntry,
    SectionStatus, SnapshotManifest, TableRef,
};
pub use offline::{convert_store, restore_store, verify_store};
pub use prune::Pruned;
pub use queued::QueuedBytes;
pub use store::{Cycle, DeviceUpdate, Prepared, Snapshot, Store};
pub use table::{
    ADDRESSES, CLIENTS, Cell, ColType, Column, LINK_SPEEDS, LINKS, MAC_TABLE, NEIGHBOURS,
    PREFIX_COLUMNS, ROUTES, Row, TABLES, TableSchema, VELOCLOUD_BGP_SESSION, VELOCLOUD_EDGE_STATE,
    VELOCLOUD_LINK_STATE, VELOCLOUD_ROUTE, table,
};

pub mod transport;
pub mod velocloud;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
