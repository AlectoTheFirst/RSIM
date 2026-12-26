//! The REST API of rsim: the request handler, the sign-in, the problem
//! details, the query identifiers, the inventory routes, the OpenAPI document, the
//! server and the files of the browser UI.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod auth;
pub mod drafts;
pub mod github;
pub mod handler;
pub mod http_client;
#[cfg(target_os = "linux")]
pub mod install;
pub mod inventory;
pub mod oidc;
pub mod openapi;
pub mod problem;
pub mod qid;
#[cfg(target_os = "linux")]
pub mod recovery;
pub mod saml;
pub mod scenarios;
pub mod server;
pub mod sso;
#[cfg(target_os = "linux")]
pub mod twins;
pub mod ui;
pub mod whatif_store;
