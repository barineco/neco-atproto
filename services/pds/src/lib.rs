#![allow(clippy::result_large_err, clippy::large_enum_variant)]

//! AT Protocol Personal Data Server (PDS).

pub mod account;
mod account_creation;
mod account_lifecycle;
pub(crate) mod admin;
pub mod api;
pub(crate) mod blob_ops;
pub(crate) mod blob_store;
pub(crate) mod builder;
pub mod content_hash;
mod contract_transport;
pub mod contracts;
pub(crate) mod core;
mod event_codec;
pub mod firehose;
pub mod hosting;
pub(crate) mod hosting_routes;
pub(crate) mod http;
pub mod inactive_import;
pub mod local_runtime;
mod migration;
pub mod oauth;
pub mod operations;
#[cfg(feature = "test-fixtures")]
pub mod persistent_state;
#[cfg(not(feature = "test-fixtures"))]
pub(crate) mod persistent_state;
pub mod plc_directory;
mod plc_tokens;
mod plc_update;
mod preferences;
pub use plc_update::PlcUpdateRecoveryFailure;
mod record_validation;
pub(crate) mod redb_store;
pub(crate) mod repo_ops;
#[cfg(feature = "test-fixtures")]
pub mod repository_store;
#[cfg(not(feature = "test-fixtures"))]
pub(crate) mod repository_store;
pub mod retention;
mod routes;
pub mod signing;

pub use routes::{xrpc_route_table, XrpcRouteAuth, XrpcRouteMethod, XrpcRouteSpec};
pub(crate) mod session;
#[cfg(feature = "test-fixtures")]
pub mod storage_ports;
#[cfg(not(feature = "test-fixtures"))]
pub(crate) mod storage_ports;
#[cfg(feature = "test-fixtures")]
pub mod store_adapter;
#[cfg(not(feature = "test-fixtures"))]
pub(crate) mod store_adapter;
pub(crate) mod write_transaction;

#[cfg(test)]
mod tests;

pub use account::{EmailTokenDeliveryPort, EmailTokenPurpose};
pub use account_lifecycle::OwnerAction;
pub use admin::ADMIN_OAUTH_SCOPE;
pub use builder::{PdsApp, PdsBuilder};
#[cfg(feature = "test-fixtures")]
pub use core::{
    install_account_creation_failure_hook, install_pause_hook, AccountCreationFailureHookGuard,
    PauseHookGuard, PausePoint,
};
pub use core::{PdsError, PlcPublicationFailure, TokenPart};
pub use local_runtime::{
    AdminSettings, LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage, PdsRuntimeFailure,
    RunningLocalPds, StopHandle,
};
pub use neco_atproto_server_core::http_host::{
    stderr_connection_failure_sink, ConnectionFailure, ConnectionFailureSink, ConnectionStage,
};
