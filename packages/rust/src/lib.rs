#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod car;
pub mod drisl;
pub mod stream;
#[rustfmt::skip]
#[allow(clippy::deref_addrof, clippy::manual_map, clippy::needless_borrow, clippy::possible_missing_else, clippy::redundant_closure, clippy::type_complexity, clippy::unnecessary_map_on_constructor, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod lexicon;
pub mod wire;
#[rustfmt::skip]
#[allow(clippy::type_complexity, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod adapter;
pub mod atproto_client;
pub mod client;
pub mod credentials;
pub mod execution_policy;
pub mod http_url;
pub mod json_failure;
pub mod oauth;
pub mod permission;
pub mod refresh_exchange;
pub mod service_auth;
#[rustfmt::skip]
#[allow(clippy::redundant_field_names, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
pub mod sdk;
#[rustfmt::skip]
#[allow(non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
mod sdk_policy;
pub mod goals;
#[rustfmt::skip]
#[allow(clippy::redundant_closure, non_snake_case, non_camel_case_types, unused_variables, unused_mut, unused_imports, dead_code)]
mod goals_generated;
mod http;
pub use atproto_client::{
    AtprotoClient, ClientFailure, ClientSessionFailureKind, ResponseShapeFailure, Session,
};
pub use client::{
    BinaryOutput, Client, ExecutionContext, ExecutionEvidence, ExecutionPhase, InputBody,
    OperationInput, OperationOutput, OperationResponse, OperationSelection, RefreshFailureOutcome,
    SdkCause, SdkFailure, SdkFailureKind, TypedOperationResponse,
};
pub use execution_policy::{
    service_expiry, ExecutionPolicy, ExpiryFailure, PolicyFailure, RouteAuthority, RouteRole,
    RouteSelection, ServiceAudience, ServiceCredential, ServiceTokenPurpose, SessionTokenPurpose,
};
pub use http::xrpc_http_configuration;
pub use sdk::*;
pub use wire::ResponseKind;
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
pub use http_url::{HttpUrl, HttpUrlFailure};
pub use json_failure::JsonFailure;
pub use service_auth::{
    parse_service_auth_jwt, verify_service_auth_jwt, verify_service_auth_with_resolver, ClaimName,
    ClaimViolation, HeaderViolation, LifetimeViolation, ServiceAuthAlgorithm, ServiceAuthClaims,
    ServiceAuthFailure, ServiceAuthPolicy, UnsupportedHeaderParameter, UnverifiedServiceAuth,
    VerifiedServiceAuth,
};
pub use stream::{decode_frame, decode_message, MessageFailure, RawStreamFrame, StreamMessage};

#[derive(Debug, Clone)]
pub struct LexiconInitializationFailure {
    cause: std::sync::Arc<adapter::AdapterLoadFailure>,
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
    use std::sync::{Arc, OnceLock};
    static CONTEXT: OnceLock<Result<adapter::Context, Arc<adapter::AdapterLoadFailure>>> =
        OnceLock::new();
    CONTEXT
        .get_or_init(|| adapter::initialize().map_err(Arc::new))
        .as_ref()
        .map_err(|cause| LexiconInitializationFailure {
            cause: Arc::clone(cause),
        })
}

#[derive(Debug, Clone)]
pub struct AdapterInitializationFailure {
    cause: std::sync::Arc<adapter::AdapterLoadFailure>,
}

impl AdapterInitializationFailure {
    pub(crate) fn from_load(cause: adapter::AdapterLoadFailure) -> Self {
        Self {
            cause: std::sync::Arc::new(cause),
        }
    }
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

pub fn initialize_adapter_from(
    bytes: &[u8],
) -> Result<adapter::AdapterLibrary, AdapterInitializationFailure> {
    let text = adapter::gunzip_static_for("adapter_library.json.gz", bytes)
        .map_err(AdapterInitializationFailure::from_load)?;
    let value = necoherence::exact_json::parse_json_text(text)
        .map_err(|source| adapter::AdapterLoadFailure::Json {
            resource: "adapter_library.json.gz",
            source: JsonFailure::from_syntax(source),
        })
        .map_err(AdapterInitializationFailure::from_load)?;
    adapter::library_from_value(&value).map_err(AdapterInitializationFailure::from_load)
}

pub fn initialize_adapter() -> Result<&'static adapter::AdapterLibrary, AdapterInitializationFailure>
{
    use std::sync::{Arc, OnceLock};
    static LIBRARY: OnceLock<Result<adapter::AdapterLibrary, Arc<adapter::AdapterLoadFailure>>> =
        OnceLock::new();
    LIBRARY
        .get_or_init(|| {
            initialize_adapter_from(adapter::ADAPTER_LIBRARY_GZ).map_err(|err| err.cause)
        })
        .as_ref()
        .map_err(|cause| AdapterInitializationFailure {
            cause: Arc::clone(cause),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn embedded_resource_failure_keeps_io_source() {
        let error = adapter::gunzip_static(b"not-gzip").expect_err("corrupt gzip must fail");
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .is_some());
        assert!(matches!(
            error,
            adapter::AdapterLoadFailure::Gzip { resource, .. } if !resource.is_empty()
        ));
    }

    #[test]
    fn graph_index_failure_keeps_json_source() {
        let error = match adapter::graph_index_from(b"{invalid-json") {
            Ok(_) => panic!("invalid JSON must fail"),
            Err(error) => error,
        };
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<JsonFailure>())
            .and_then(|source| source.source())
            .and_then(|source| {
                source.downcast_ref::<necoherence::exact_json::JsonSyntaxFailure>()
            })
            .is_some());
        assert!(matches!(
            error,
            adapter::AdapterLoadFailure::Json { resource, .. } if !resource.is_empty()
        ));
    }

    #[test]
    fn decode_graph_json_failure_keeps_json_source() {
        let context = initialize_lexicon().expect("lexicon context");
        let error = adapter::decode_graph_json(
            context,
            "com.atproto.server.createSession@/defs/main/output/schema/properties/did",
            "{invalid",
        )
        .expect_err("invalid graph JSON must fail");
        assert!(matches!(error, adapter::AdapterRuntimeFailure::Json(_)));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<adapter::ParseJsonFailure>())
            .is_some());
    }

    #[test]
    fn origin_field_missing_names_condition() {
        let value = necoherence::exact_json::JsonValue::Obj(Vec::new());
        let error = adapter::parse_origin(&value).expect_err("missing origin field must fail");
        assert!(error.source().is_none());
        assert!(error.to_string().contains("missing origin field"));
    }

    #[test]
    fn initialize_adapter_failure_keeps_load_source() {
        let error =
            initialize_adapter_from(b"not-gzip").expect_err("corrupt adapter archive must fail");
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<adapter::AdapterLoadFailure>())
            .is_some());
    }

    #[test]
    fn wire_context_failure_keeps_lexicon_source() {
        let context = initialize_lexicon().expect("lexicon context");
        let generation = context.generation();
        let error = context
            .wire_context_with(|_| {
                Err(
                    necoherence::semantic_codegen_runtime::GenerationBasisMismatch {
                        held: generation.input().basis.clone(),
                        required: generation.input().basis.clone(),
                    },
                )
            })
            .err()
            .expect("injected basis mismatch must fail");
        assert!(matches!(error, adapter::AdapterRuntimeFailure::Basis(_)));
        assert!(error
            .source()
            .and_then(|source| {
                source
                    .downcast_ref::<necoherence::semantic_codegen_runtime::GenerationBasisMismatch>(
                    )
            })
            .is_some());
    }

    #[test]
    fn initialize_failure_keeps_load_source() {
        let error = match adapter::initialize_from(b"not-gzip") {
            Ok(_) => panic!("corrupt graph bytes must fail"),
            Err(error) => error,
        };
        assert!(error
            .source()
            .and_then(|source| {
                source
                    .downcast_ref::<necoherence::semantic_codegen_runtime::CompressedGraphFailure>()
            })
            .is_some());
    }
}
