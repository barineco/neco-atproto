#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod car;
pub mod drisl;
pub mod stream;
#[rustfmt::skip]
#[allow(clippy::all, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod lexicon;
pub mod wire;
#[rustfmt::skip]
#[allow(clippy::all, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod adapter;
pub mod atproto_client;
pub mod client;
pub mod credentials;
pub mod execution_policy;
pub mod oauth;
pub mod permission;
pub mod service_auth;
#[rustfmt::skip]
#[allow(clippy::all, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod sdk;
#[rustfmt::skip]
#[allow(clippy::all, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
mod sdk_policy;
pub mod goals;
#[rustfmt::skip]
#[allow(clippy::all, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
mod goals_generated;
mod http;
pub use atproto_client::{AtprotoClient, ClientFailure, Session};
pub use client::{
    BinaryOutput, Client, ExecutionContext, ExecutionEvidence, ExecutionPhase, InputBody,
    OperationInput, OperationOutput, OperationResponse, OperationSelection, SdkCause, SdkFailure,
    SdkFailureKind, TypedOperationResponse,
};
pub use execution_policy::{
    ExecutionPolicy, PolicyFailure, RouteAuthority, RouteRole, RouteSelection, ServiceAudience,
    ServiceCredential, ServiceTokenPurpose, SessionTokenPurpose,
};
pub use http::xrpc_http_configuration;
pub use sdk::*;
pub mod subscription;
pub use subscription::{
    EndpointCondition, RemoteErrorClassification, RemoteSubscriptionError, SequenceCondition,
    SubscribeReposMessage, SubscribeReposParameters, Subscription, SubscriptionCause,
    SubscriptionCondition, SubscriptionControl, SubscriptionCursor, SubscriptionDelivery,
    SubscriptionEnd, SubscriptionEndpoint, SubscriptionFailure, SubscriptionOpen,
    SubscriptionPhase, SubscriptionReceive, SubscriptionRequest, SubscriptionRetryAdvice,
    SubscriptionWebSocketControl,
};

pub use car::{decode_car, CarBlock, CarEnvelope, CarLimits};
pub use drisl::{decode_drisl, DecodeFailure, DrislValue, SourceEvidence};
pub use service_auth::{
    parse_service_auth_jwt, verify_service_auth_jwt, verify_service_auth_with_resolver,
    ServiceAuthAlgorithm, ServiceAuthClaims, ServiceAuthFailure, ServiceAuthPolicy,
    UnverifiedServiceAuth, VerifiedServiceAuth,
};
pub use stream::{decode_frame, decode_message, MessageFailure, RawStreamFrame, StreamMessage};

#[derive(Debug, Clone)]
pub struct LexiconInitializationFailure {
    cause: std::sync::Arc<necoherence::semantic_exchange::GenerationFailure>,
}

impl std::fmt::Display for LexiconInitializationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.cause.fmt(formatter)
    }
}

impl std::error::Error for LexiconInitializationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

pub fn initialize_lexicon() -> Result<&'static adapter::Context, LexiconInitializationFailure> {
    use necoherence::semantic_exchange::GenerationFailure;
    use std::sync::{Arc, OnceLock};
    static CONTEXT: OnceLock<Result<adapter::Context, Arc<GenerationFailure>>> = OnceLock::new();
    CONTEXT
        .get_or_init(|| adapter::initialize().map_err(Arc::new))
        .as_ref()
        .map_err(|cause| LexiconInitializationFailure {
            cause: Arc::clone(cause),
        })
}

#[derive(Debug, Clone)]
pub struct AdapterInitializationFailure {
    cause: std::sync::Arc<serde_json::Error>,
}

impl std::fmt::Display for AdapterInitializationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.cause.fmt(formatter)
    }
}

impl std::error::Error for AdapterInitializationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause.as_ref())
    }
}

pub fn initialize_adapter() -> Result<&'static adapter::AdapterLibrary, AdapterInitializationFailure>
{
    use std::sync::{Arc, OnceLock};
    static LIBRARY: OnceLock<Result<adapter::AdapterLibrary, Arc<serde_json::Error>>> =
        OnceLock::new();
    LIBRARY
        .get_or_init(|| adapter::library().map_err(Arc::new))
        .as_ref()
        .map_err(|cause| AdapterInitializationFailure {
            cause: Arc::clone(cause),
        })
}
