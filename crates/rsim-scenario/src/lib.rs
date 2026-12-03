//! The named scenarios: the scenario file with its layers and revisions,
//! the layers of a revision for the build of a twin, and the scenario
//! folder. Only the module [`folder`] writes files, and it writes only in
//! the scenario folder.

pub mod file;
pub mod folder;
pub mod layers;

pub use file::{File, Revision, Slot};
pub use folder::Folder;
pub use layers::Plan;
