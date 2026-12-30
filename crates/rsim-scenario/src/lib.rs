//! The named scenarios: the scenario file with its layers and revisions,
//! the portable scenario, the layers of a revision for the build of a
//! twin, and the scenario store with the scenario folder and the store in
//! memory. Only the module [`folder`] writes files, and it writes only in
//! the scenario folder.

pub mod file;
pub mod folder;
pub mod history;
pub mod layers;
pub mod spec;
pub mod store;

pub use file::{File, Revision, Slot};
pub use folder::Folder;
pub use layers::Plan;
pub use store::{MemoryStore, ScenarioStore, Stored};
