#![allow(clippy::result_large_err, clippy::large_enum_variant)]

//! AT Protocol Personal Data Server (PDS).

pub mod account;
mod account_creation;
pub mod admin;
pub mod api;
pub(crate) mod blob_ops;
pub mod blob_store;
pub(crate) mod builder;
pub mod content_hash;
mod contract_transport;
pub mod contracts;
pub(crate) mod core;
pub mod event_log;
pub mod firehose;
pub mod hosting;
pub(crate) mod hosting_routes;
pub(crate) mod http;
pub mod inactive_import;
pub mod local_runtime;
pub mod oauth;
pub mod operations;
pub mod persistent_state;
pub mod plc_directory;
mod plc_tokens;
mod plc_update;
mod preferences;
pub use plc_update::PlcUpdateRecoveryFailure;
mod record_validation;
pub mod redb_store;
pub(crate) mod repo_ops;
pub mod repository_store;
pub mod retention;
mod routes;
pub mod signing;

pub use routes::{xrpc_route_table, XrpcRouteAuth, XrpcRouteMethod, XrpcRouteSpec};
pub(crate) mod session;
pub mod storage_ports;
pub mod store_adapter;

#[cfg(test)]
mod tests;

pub use account::{EmailTokenDeliveryPort, EmailTokenPurpose};
pub use builder::{PdsApp, PdsBuilder};
pub use core::{PdsError, PlcPublicationFailure};
pub use local_runtime::{
    LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage, PdsRuntimeFailure, RunningLocalPds,
    StopHandle,
};
