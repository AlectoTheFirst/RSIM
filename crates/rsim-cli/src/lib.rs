//! The library of `rsim` and `rsim-mcp`: the query input, the JSON output of
//! version 2, the text output and the commands.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

#[cfg(test)]
extern crate self as rsim_cli;

pub mod application;
pub mod args;
pub mod blast;
pub mod claims;
pub mod commands;
mod demand;
pub use rsim_core::work;
pub mod config;
pub mod diff;
pub mod error;
pub mod frame;
pub mod impact;
pub mod json;
pub mod lifecycle;
pub mod model;
pub mod query;
pub mod scenarios;
pub mod service;
pub mod set_query;
pub mod sources;
pub mod suites;
pub mod tables;
pub mod text;
pub mod topology;

pub use commands::StepRef;
pub use error::{ErrorCode, QueryError};
pub use query::{IcmpType, Protocol, QueryInput, TcpFlag};
pub use rsim_engine::Twin;
pub use set_query::SetInput;

#[cfg(test)]
#[path = "../../../tests/cases.rs"]
mod cases;
