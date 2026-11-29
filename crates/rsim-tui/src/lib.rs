//! The terminal client of `rsim-api`: the env file, the HTTP client, the
//! state of the views, the drawing of the screen, the export of a table and
//! the query view.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod answer;
pub mod app;
pub mod catalog;
pub mod client;
pub mod command;
pub mod env;
pub mod export;
pub mod line;
pub mod query;
pub mod theme;
pub mod trace;
pub mod view;
