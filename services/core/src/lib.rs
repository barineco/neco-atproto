//! XRPC server framework for AT Protocol.

pub mod auth;
pub mod context;
pub mod dag_cbor;
pub mod error;
#[cfg(feature = "host-adapter")]
pub mod host_adapter;
#[cfg(feature = "host-adapter")]
pub mod http_host;
pub mod json;
pub mod router;
pub mod state;

#[cfg(feature = "host-adapter")]
pub use host_adapter::{
    bearer_auth, binary_procedure_handler, binary_query_handler, procedure_handler, query_handler,
    xrpc_error_response,
};
pub use router::{xrpc_route, Router};
pub use state::PdsState;

pub use neco_atproto_xrpc::server::{AuthInfo, XrpcErrorResponse};
