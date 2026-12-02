#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod auth;
pub mod endpoint_fns;
pub mod error;
pub mod network;
pub mod request;
pub mod response;
pub mod server;
pub mod transport;
pub mod wire;
pub mod xrpc_call;

pub use error::{XrpcFailure, XrpcFailureKind};
pub use request::{QueryValue, XrpcBody, XrpcMethod, XrpcRequest};
pub use response::{decode_response, XrpcResponse};
pub use wire::{build_wire, XrpcOrigin};
pub use xrpc_call::execute_xrpc;

pub use endpoint_fns::EndpointFns;
pub use network::{
    absolute_target, instruction_digest, CausalIdentity, ExecutionFailure, HttpHostAdapter,
    OperationExecution, OperationExecutor,
};
pub use xrpc_call::execute_http;
