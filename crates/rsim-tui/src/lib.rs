//! The terminal client of `rsim-api`: the env file, the HTTP client, the
//! state of the views, the drawing of the screen and the export of a table.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod app;
pub mod catalog;
pub mod client;
pub mod command;
pub mod env;
pub mod export;
pub mod theme;
pub mod view;
