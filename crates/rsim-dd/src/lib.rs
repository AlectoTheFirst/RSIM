//! Reduced ordered binary decision diagrams with complement edges.
//!
//! The engine works with bits and levels. It has no packet types. A root
//! arena holds the nodes that are built once, and freezes into a read-only
//! [`Frozen`] arena that all threads share. A scratch arena reads a frozen
//! arena and holds the nodes of one query, up to a node budget.
//!
//! [`Dd::new`] asserts the level bound. A scratch allocation that exceeds
//! the node budget returns an error.

mod checked;
mod dd;
mod edge;
mod error;
mod hash;
#[cfg(feature = "dd-shadow")]
mod plain;
mod unique;

pub use checked::{Dd, Edge, Frozen, MapId};
pub use error::DdError;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
