//! The terminal client of `rsim-api`: the env file, the HTTP client, the
//! state of the views, the drawing of the screen, the export of a table,
//! the query view, the claim view, the difference view, the topology view
//! and the search view.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod answer;
pub mod app;
pub mod catalog;
pub mod claim;
pub mod client;
pub mod command;
pub mod diff;
pub mod env;
pub mod export;
pub mod form;
pub mod frame;
pub mod ladder;
pub mod layout;
pub mod line;
pub mod map;
pub mod query;
pub mod report;
pub mod search;
pub mod theme;
pub mod topology;
pub mod trace;
pub mod view;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
