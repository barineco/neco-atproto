use crate::{
    adapter,
    credentials::{SessionCredential, StoredSession},
    execution_policy::{
        CheckedRequest, CredentialView, ExecutionPolicy, PolicyFailure, RouteSelection,
        ServiceCredential, SessionTokenPurpose,
    },
    oauth, wire,
};
use neco_atproto_core::Nsid;
use neco_atproto_xrpc::{
    OperationExecutor, QueryValue, XrpcBody, XrpcMethod, XrpcRequest, XrpcResponse,
};
use necoherence::{
    exact_json::JsonValue,
    network_effect::{NetworkOutcome, RawHeaderField, RawHttpResponse},
};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationSelection {
    Lexicon(&'static str),
    BlueskyVideoUpload,
}
impl OperationSelection {
    pub fn identity(self) -> &'static str {
        match self {
            Self::Lexicon(identity) => identity,
            Self::BlueskyVideoUpload => "app.bsky.video.uploadVideo",
        }
    }
}
pub struct OperationInput<'a> {
    pub parameters: JsonValue,
    pub body: InputBody<'a>,
}
pub enum InputBody<'a> {
    Empty,
    Json(JsonValue),
    Binary {
        media_type: &'a str,
        bytes: &'a [u8],
    },
}
pub struct ExecutionContext<'a> {
    route: RouteSelection,
    authority: ExecutionAuthority<'a>,
}
enum ExecutionAuthority<'a> {
    Anonymous(&'a mut dyn OperationExecutor),
    Bearer {
        executor: &'a mut dyn OperationExecutor,
        session: &'a StoredSession,
    },
    BearerRefresh {
        executor: &'a mut dyn OperationExecutor,
        grant: &'a oauth::slot::RefreshGrant,
    },
    OAuth {
        http: &'a mut oauth::OAuthHttpClient,
        store: &'a mut dyn oauth::OAuthSessionStore,
        control: oauth::OAuthExecutionControl,
    },
    Service {
        executor: &'a mut dyn OperationExecutor,
        credential: &'a ServiceCredential,
        now_seconds: u64,
    },
}
impl<'a> ExecutionContext<'a> {
    pub fn anonymous(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
    ) -> Result<Self, SdkFailure> {
        check_endpoint(&route, executor)?;
        Ok(Self {
            route,
            authority: ExecutionAuthority::Anonymous(executor),
        })
    }
    pub fn bearer(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
        session: &'a StoredSession,
    ) -> Result<Self, SdkFailure> {
        check_endpoint(&route, executor)?;
        if !matches!(session.credential(), SessionCredential::Bearer(_)) {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Credential,
            ));
        }
        if session.binding().resource_url().origin() != route.origin().as_url().origin() {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Origin,
            ));
        }
        Ok(Self {
            route,
            authority: ExecutionAuthority::Bearer { executor, session },
        })
    }
    pub fn bearer_refresh(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
        grant: &'a oauth::slot::RefreshGrant,
    ) -> Result<Self, SdkFailure> {
        let session = grant.session();
        check_endpoint(&route, executor)?;
        if !matches!(session.credential(), SessionCredential::Bearer(_)) {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Credential,
            ));
        }
        if session.binding().resource_url().origin() != route.origin().as_url().origin() {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Origin,
            ));
        }
        Ok(Self {
            route,
            authority: ExecutionAuthority::BearerRefresh { executor, grant },
        })
    }
    pub fn oauth(
        route: RouteSelection,
        http: &'a mut oauth::OAuthHttpClient,
        store: &'a mut dyn oauth::OAuthSessionStore,
        control: oauth::OAuthExecutionControl,
    ) -> Result<Self, SdkFailure> {
        oauth::metadata::ServerOrigin::parse(http.network(), route.origin().as_url().as_str())
            .map_err(|cause| {
                let mut failure = oauth::values::invalid(oauth::OAuthPredicate::Resource);
                failure.cause.metadata_condition = Some(cause.field);
                SdkFailure::new(
                    "",
                    ExecutionPhase::Context,
                    SdkFailureKind::Policy,
                    SdkCause::OAuth(failure),
                )
            })?;
        Ok(Self {
            route,
            authority: ExecutionAuthority::OAuth {
                http,
                store,
                control,
            },
        })
    }
    pub fn service(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
        credential: &'a ServiceCredential,
        now_seconds: u64,
    ) -> Result<Self, SdkFailure> {
        check_endpoint(&route, executor)?;
        Ok(Self {
            route,
            authority: ExecutionAuthority::Service {
                executor,
                credential,
                now_seconds,
            },
        })
    }
    pub fn route(&self) -> &RouteSelection {
        &self.route
    }
}
fn check_endpoint(
    route: &RouteSelection,
    executor: &dyn OperationExecutor,
) -> Result<(), SdkFailure> {
    let endpoint = neco_atproto_xrpc::XrpcOrigin::parse(executor.endpoint()).map_err(|cause| {
        SdkFailure::new(
            "",
            ExecutionPhase::Context,
            SdkFailureKind::Xrpc,
            SdkCause::Xrpc(cause),
        )
    })?;
    if endpoint.as_url().origin() != route.origin().as_url().origin() {
        return Err(policy_failure(
            "",
            ExecutionPhase::Context,
            PolicyFailure::Origin,
        ));
    }
    Ok(())
}
pub enum ExecutionEvidence {
    Network(Box<neco_atproto_xrpc::OperationExecution>),
    OAuth(oauth::OAuthResponse),
}
impl fmt::Debug for ExecutionEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Network(_) => "ExecutionEvidence::Network",
            Self::OAuth(_) => "ExecutionEvidence::OAuth",
        })
    }
}
pub enum OperationOutput {
    Empty,
    Json(adapter::DecodedValue),
    Binary { media_type: String, bytes: Vec<u8> },
}
pub struct OperationResponse {
    pub operation_identity: String,
    pub output: OperationOutput,
    pub http: XrpcResponse,
    pub execution: ExecutionEvidence,
    issuer_binding: Option<crate::credentials::StoredSessionBinding>,
}
pub struct TypedOperationResponse<T> {
    pub operation_identity: String,
    pub output: T,
    pub http: XrpcResponse,
    pub execution: ExecutionEvidence,
    issuer_binding: Option<crate::credentials::StoredSessionBinding>,
}
pub struct BinaryOutput {
    pub media_type: String,
    pub bytes: Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionPhase {
    Initialization,
    Context,
    Selection,
    Codec,
    Preflight,
    Wire,
    Dispatch,
    Response,
    Projection,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkFailureKind {
    Initialization,
    Policy,
    Wire,
    Runtime,
    Xrpc,
    Network,
    OAuth,
    Store,
    DeclaredRemote,
    UnknownRemote,
    MalformedRemote,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshFailureOutcome {
    NotSent(crate::refresh_exchange::NotSentFailure),
    Rejected(crate::refresh_exchange::Rejection),
    Unknown(crate::refresh_exchange::UnknownFailure),
}
pub enum SdkCause {
    Policy(PolicyFailure),
    Wire(wire::WireFailure),
    Runtime(adapter::AdapterRuntimeFailure),
    Xrpc(neco_atproto_xrpc::XrpcFailure),
    Execution(neco_atproto_xrpc::ExecutionFailure),
    OAuth(oauth::OAuthFailure),
    Store(oauth::OAuthStoreFailure),
    LexiconInitialization(crate::LexiconInitializationFailure),
    AdapterInitialization(crate::AdapterInitializationFailure),
    Refresh {
        outcome: RefreshFailureOutcome,
        source: Option<Box<SdkCause>>,
    },
}
impl SdkCause {
    fn category(&self) -> &'static str {
        match self {
            Self::Policy(_) => "Policy",
            Self::Wire(_) => "Wire",
            Self::Runtime(_) => "Runtime",
            Self::Xrpc(_) => "Xrpc",
            Self::Execution(_) => "Execution",
            Self::OAuth(_) => "OAuth",
            Self::Store(_) => "Store",
            Self::LexiconInitialization(_) => "LexiconInitialization",
            Self::AdapterInitialization(_) => "AdapterInitialization",
            Self::Refresh { .. } => "Refresh",
        }
    }
    pub fn refresh_outcome(&self) -> Option<&RefreshFailureOutcome> {
        match self {
            Self::Refresh { outcome, .. } => Some(outcome),
            _ => None,
        }
    }
}
impl fmt::Debug for SdkCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.category())
    }
}
impl fmt::Display for SdkCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.category())
    }
}
impl std::error::Error for SdkCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Policy(cause) => Some(cause),
            Self::Wire(cause) => Some(cause),
            Self::Runtime(cause) => Some(cause),
            Self::Xrpc(cause) => Some(cause),
            Self::Execution(cause) => Some(cause),
            Self::OAuth(cause) => Some(cause),
            Self::Store(cause) => Some(cause),
            Self::LexiconInitialization(cause) => Some(cause),
            Self::AdapterInitialization(cause) => Some(cause),
            Self::Refresh { source, .. } => source
                .as_deref()
                .map(|cause| cause as &(dyn std::error::Error + 'static)),
        }
    }
}
struct SdkFailureDetails {
    server: Option<String>,
    observation: Option<ExecutionEvidence>,
    cause: SdkCause,
}
pub struct SdkFailure {
    pub operation_identity: String,
    pub phase: ExecutionPhase,
    pub kind: SdkFailureKind,
    details: Box<SdkFailureDetails>,
}
impl SdkFailure {
    pub(crate) fn new(
        identity: &str,
        phase: ExecutionPhase,
        kind: SdkFailureKind,
        cause: SdkCause,
    ) -> Self {
        Self {
            operation_identity: identity.into(),
            phase,
            kind,
            details: Box::new(SdkFailureDetails {
                server: None,
                observation: None,
                cause,
            }),
        }
    }
    pub fn cause(&self) -> &SdkCause {
        &self.details.cause
    }
    pub fn refresh_outcome(&self) -> Option<&RefreshFailureOutcome> {
        self.details.cause.refresh_outcome()
    }
    pub fn observation(&self) -> Option<&ExecutionEvidence> {
        self.details.observation.as_ref()
    }
    fn at_server(mut self, origin: &str) -> Self {
        self.details.server = Some(origin.to_owned());
        self
    }
    fn observed(mut self, observation: ExecutionEvidence) -> Self {
        self.details.observation = Some(observation);
        self
    }
}
impl fmt::Debug for SdkFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdkFailure")
            .field("phase", &self.phase)
            .field("kind", &self.kind)
            .field("cause", &self.details.cause)
            .finish()
    }
}
impl fmt::Display for SdkFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {:?}: {:?}",
            self.operation_identity, self.phase, self.kind
        )?;
        let inner_cause = match &self.details.cause {
            SdkCause::Refresh {
                source: Some(inner),
                ..
            } => inner.as_ref(),
            other => other,
        };
        let xrpc = match inner_cause {
            SdkCause::Xrpc(cause) => Some(cause),
            _ => None,
        };
        if let Some(origin) = self.details.server.as_deref().or_else(|| {
            xrpc.map(|cause| cause.origin())
                .filter(|origin| !origin.is_empty())
        }) {
            write!(f, ", server {origin}")?;
        }
        let response = match &self.details.observation {
            Some(ExecutionEvidence::Network(execution)) => match &execution.terminal.outcome {
                NetworkOutcome::Response { response, .. } => Some(response),
                _ => None,
            },
            _ => None,
        }
        .or_else(|| xrpc.and_then(|cause| cause.response_observation()));
        if let Some(status) = response.and_then(|response| response.status.to_u64()) {
            write!(f, ", HTTP {status}")?;
        } else if let Some(ExecutionEvidence::OAuth(response)) = &self.details.observation {
            write!(f, ", HTTP {}", response.status)?;
        }
        if let Some((error, message)) = xrpc.and_then(|cause| cause.remote_error()) {
            write!(f, ", error {error}")?;
            if let Some(message) = message {
                write!(f, ", message {message}")?;
            }
        }
        match inner_cause {
            SdkCause::Wire(cause) => {
                write!(f, ", cause {}", cause.condition)?;
                if !cause.field.is_empty() {
                    write!(f, " at {}", cause.field)?;
                }
                if !cause.observed.is_empty() {
                    write!(f, ": {}", cause.observed)?;
                }
            }
            SdkCause::Xrpc(cause)
                if matches!(
                    cause.kind(),
                    neco_atproto_xrpc::XrpcFailureKind::Decode
                        | neco_atproto_xrpc::XrpcFailureKind::Http
                ) =>
            {
                write!(f, ", cause {}", cause.condition())?;
            }
            SdkCause::OAuth(cause) => write!(f, ", cause {cause}")?,
            SdkCause::Runtime(cause) if self.kind == SdkFailureKind::Wire => match cause {
                adapter::AdapterRuntimeFailure::Runtime(adapter::RuntimeFailure::Validation(
                    necoherence::semantic_validation::ValidationFailure::Value(failure),
                )) => write!(f, ", cause {:?}", failure.condition)?,
                other => write!(f, ", cause codec_failure: {other}")?,
            },
            _ => {}
        }
        Ok(())
    }
}
impl std::error::Error for SdkFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.details.cause)
    }
}
pub(crate) fn wrap_refresh_sdk_failure(
    mut failure: SdkFailure,
    outcome: RefreshFailureOutcome,
) -> SdkFailure {
    let dummy = SdkCause::Policy(PolicyFailure::Credential);
    let inner = std::mem::replace(&mut failure.details.cause, dummy);
    failure.details.cause = SdkCause::Refresh {
        outcome,
        source: Some(Box::new(inner)),
    };
    failure
}
fn policy_failure(identity: &str, phase: ExecutionPhase, cause: PolicyFailure) -> SdkFailure {
    SdkFailure::new(
        identity,
        phase,
        SdkFailureKind::Policy,
        SdkCause::Policy(cause),
    )
}
fn wire_failure(identity: &str, cause: wire::WireFailure) -> SdkFailure {
    SdkFailure::new(
        identity,
        ExecutionPhase::Codec,
        SdkFailureKind::Wire,
        SdkCause::Wire(cause),
    )
}
fn runtime_failure(
    identity: &str,
    phase: ExecutionPhase,
    cause: adapter::AdapterRuntimeFailure,
) -> SdkFailure {
    SdkFailure::new(
        identity,
        phase,
        SdkFailureKind::Runtime,
        SdkCause::Runtime(cause),
    )
}
struct Contract<'a> {
    operation: &'a adapter::Operation,
    provider_output: Option<String>,
}
struct EncodedInput {
    parameters: JsonValue,
    query: Vec<(String, QueryValue)>,
    body: XrpcBody,
}
pub struct Client {
    context: &'static adapter::Context,
    library: &'static adapter::AdapterLibrary,
    policy: ExecutionPolicy,
}
impl Client {
    pub fn new() -> Result<Self, SdkFailure> {
        let context = crate::initialize_lexicon().map_err(|cause| {
            SdkFailure::new(
                "",
                ExecutionPhase::Initialization,
                SdkFailureKind::Initialization,
                SdkCause::LexiconInitialization(cause),
            )
        })?;
        let library = crate::initialize_adapter().map_err(|cause| {
            SdkFailure::new(
                "",
                ExecutionPhase::Initialization,
                SdkFailureKind::Initialization,
                SdkCause::AdapterInitialization(cause),
            )
        })?;
        let policy = ExecutionPolicy::new()
            .map_err(|cause| policy_failure("", ExecutionPhase::Initialization, cause))?;
        Ok(Self {
            context,
            library,
            policy,
        })
    }
    pub fn policy(&self) -> &ExecutionPolicy {
        &self.policy
    }
    pub fn refresh_session_exchange(
        &self,
        route: RouteSelection,
        transport: &mut dyn crate::refresh_exchange::ExchangeTransport,
        session: &StoredSession,
    ) -> crate::refresh_exchange::RefreshExchange<StoredSession> {
        crate::refresh_exchange::exchange_refresh_session(&self.policy, &route, transport, session)
    }
    pub(crate) fn refresh_session_exchange_with_handle(
        &self,
        route: RouteSelection,
        transport: &mut dyn crate::refresh_exchange::ExchangeTransport,
        session: &StoredSession,
    ) -> crate::refresh_exchange::RefreshExchange<(StoredSession, String)> {
        crate::refresh_exchange::exchange_refresh_session_with_handle(
            &self.policy,
            &route,
            transport,
            session,
        )
    }
    pub fn delete_session_exchange(
        &self,
        route: RouteSelection,
        transport: &mut dyn crate::refresh_exchange::ExchangeTransport,
        session: &StoredSession,
    ) -> crate::refresh_exchange::RefreshExchange<()> {
        crate::refresh_exchange::exchange_delete_session(&self.policy, &route, transport, session)
    }
    pub fn subscription_request(
        &self,
        endpoint: crate::subscription::SubscriptionEndpoint,
        parameters: crate::subscription::SubscribeReposParameters,
    ) -> Result<crate::subscription::SubscriptionRequest, crate::subscription::SubscriptionFailure>
    {
        crate::subscription::SubscriptionRequest::new(
            self,
            self.context,
            self.library,
            endpoint,
            parameters,
        )
    }
    pub fn acquire_service(
        &self,
        execution: &mut ExecutionContext<'_>,
        audience: impl Into<crate::ServiceAudience>,
        lxm: Nsid,
        expires_at: u64,
        purpose: crate::ServiceTokenPurpose,
        recipient: neco_atproto_xrpc::XrpcOrigin,
    ) -> Result<ServiceCredential, SdkFailure> {
        let exp_int = necoherence::semantic_codegen_runtime::Integer::from(expires_at);
        let validated_exp = crate::execution_policy::service_expiry(self.context, &exp_int)
            .map_err(|cause| match cause {
                crate::execution_policy::ExpiryFailure::Policy(policy) => policy_failure(
                    "com.atproto.server.getServiceAuth",
                    ExecutionPhase::Codec,
                    policy,
                ),
                crate::execution_policy::ExpiryFailure::Runtime(runtime) => runtime_failure(
                    "com.atproto.server.getServiceAuth",
                    ExecutionPhase::Codec,
                    runtime,
                ),
            })?;
        let audience = audience.into();
        let parameters = crate::lexicon::com_atproto_server_getServiceAuth__defs_main_parameters {
            aud: audience.as_str().into(),
            lxm: Some(lxm.as_str().into()),
            exp: Some(exp_int),
            extras: Vec::new(),
        };
        let response = crate::sdk::get_service_auth(self, execution, parameters)?;
        let Some(issuer) = response.issuer_binding else {
            return Err(policy_failure(
                "com.atproto.server.getServiceAuth",
                ExecutionPhase::Response,
                PolicyFailure::Credential,
            )
            .observed(response.execution));
        };
        let token = response.output.token;
        ServiceCredential::from_acquisition(
            &issuer,
            audience,
            lxm,
            validated_exp,
            purpose,
            recipient,
            token,
        )
        .map_err(|cause| {
            policy_failure(
                "com.atproto.server.getServiceAuth",
                ExecutionPhase::Response,
                cause,
            )
            .observed(response.execution)
        })
    }
    pub fn acquire_bluesky_video_upload(
        &self,
        execution: &mut ExecutionContext<'_>,
        now_seconds: u64,
    ) -> Result<ServiceCredential, SdkFailure> {
        let (audience, lxm, expires_at, purpose, recipient) = self
            .bluesky_video_acquisition_binding(execution.route.origin(), now_seconds)
            .map_err(|cause| {
                policy_failure("app.bsky.video.uploadVideo", ExecutionPhase::Context, cause)
            })?;
        self.acquire_service(execution, audience, lxm, expires_at, purpose, recipient)
    }
    pub(crate) fn bluesky_video_acquisition_binding(
        &self,
        issuer_resource: &neco_atproto_xrpc::XrpcOrigin,
        now_seconds: u64,
    ) -> Result<
        (
            crate::ServiceAudience,
            Nsid,
            u64,
            crate::ServiceTokenPurpose,
            neco_atproto_xrpc::XrpcOrigin,
        ),
        PolicyFailure,
    > {
        let expires_at = now_seconds.checked_add(1800).ok_or(PolicyFailure::Expiry)?;
        let (audience, lxm, recipient, purpose) = self
            .policy
            .provider_binding(OperationSelection::BlueskyVideoUpload, issuer_resource)?;
        Ok((audience, lxm, expires_at, purpose, recipient))
    }
    pub fn encode_native<T: crate::lexicon::WireValue>(
        &self,
        identity: &str,
        type_id: &str,
        value: &T,
    ) -> Result<JsonValue, SdkFailure> {
        let text = adapter::encode_native(self.context, type_id, value)
            .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
        necoherence::exact_json::parse_json_text(&text).map_err(|cause| {
            wire_failure(
                identity,
                wire::WireFailure::local(identity, "input", "json", "native encoding")
                    .with_source(adapter::ParseJsonFailure(cause)),
            )
        })
    }
    fn contract(&self, selection: OperationSelection) -> Result<Contract<'_>, SdkFailure> {
        let identity = selection.identity();
        if self.library.subscription(identity).is_some() {
            return Err(policy_failure(
                identity,
                ExecutionPhase::Selection,
                PolicyFailure::SubscriptionRequiresStream,
            ));
        }
        let operation = self.library.operation(identity).ok_or_else(|| {
            policy_failure(
                identity,
                ExecutionPhase::Selection,
                PolicyFailure::UnknownOperation,
            )
        })?;
        let provider_output = if selection == OperationSelection::BlueskyVideoUpload {
            let (_, output) = self
                .policy
                .provider_contract(identity)
                .map_err(|cause| policy_failure(identity, ExecutionPhase::Selection, cause))?;
            Some(
                self.library
                    .values
                    .iter()
                    .find(|value| {
                        crate::wire::json_field(value, "identity").and_then(crate::wire::json_str)
                            == Some(output)
                    })
                    .and_then(|value| {
                        crate::wire::json_field(value, "type_id").and_then(crate::wire::json_str)
                    })
                    .ok_or_else(|| {
                        policy_failure(
                            identity,
                            ExecutionPhase::Selection,
                            PolicyFailure::Projection,
                        )
                    })?
                    .into(),
            )
        } else {
            None
        };
        Ok(Contract {
            operation,
            provider_output,
        })
    }
    fn codec(&self, identity: &str, type_id: &str) -> Result<adapter::Codec, SdkFailure> {
        wire::value_codec(type_id).map_err(|cause| {
            wire_failure(identity, wire::WireFailure::codec(identity, "codec", cause))
        })
    }
    fn encode(
        &self,
        selection: OperationSelection,
        contract: &Contract<'_>,
        input: OperationInput<'_>,
    ) -> Result<EncodedInput, SdkFailure> {
        let identity = selection.identity();
        let operation = contract.operation;
        let params_descriptor = adapter::type_descriptor(&operation.params).map_err(|cause| {
            runtime_failure(
                identity,
                ExecutionPhase::Codec,
                adapter::AdapterRuntimeFailure::Load(cause),
            )
        })?;
        let parameters = if selection == OperationSelection::BlueskyVideoUpload {
            let (names, _) = self
                .policy
                .provider_contract(identity)
                .map_err(|cause| policy_failure(identity, ExecutionPhase::Codec, cause))?;
            let JsonValue::Obj(fields) = &input.parameters else {
                return Err(policy_failure(
                    identity,
                    ExecutionPhase::Codec,
                    PolicyFailure::ProviderQuery,
                ));
            };
            if fields.len() != names.len()
                || names.iter().any(|name| {
                    fields
                        .iter()
                        .filter(|(key, value)| key == name && matches!(value, JsonValue::Str(_)))
                        .count()
                        != 1
                })
            {
                return Err(policy_failure(
                    identity,
                    ExecutionPhase::Codec,
                    PolicyFailure::ProviderQuery,
                ));
            }
            for (name, value) in fields {
                if let JsonValue::Str(value) = value {
                    if name == "did" {
                        if let Err(err) = neco_atproto_core::Did::new(value.clone()) {
                            let _err = err;
                            return Err(policy_failure(
                                identity,
                                ExecutionPhase::Codec,
                                PolicyFailure::ProviderQuery,
                            ));
                        }
                    }
                }
            }
            input.parameters
        } else if params_descriptor
            .as_ref()
            .is_some_and(|descriptor| descriptor.kind == "Unit")
        {
            if !matches!(&input.parameters, JsonValue::Obj(fields) if fields.is_empty()) {
                return Err(wire_failure(
                    identity,
                    wire::WireFailure::local(
                        identity,
                        "parameters",
                        "unexpected_parameters",
                        "nonempty Unit",
                    ),
                ));
            }
            input.parameters
        } else {
            let codec = self.codec(identity, &operation.params)?;
            let text = necoherence::semantic_codegen_runtime::encode_json(&input.parameters)
                .map_err(|cause| {
                    wire_failure(
                        identity,
                        wire::WireFailure::local(identity, "parameters", "json", "serialization")
                            .with_source(cause),
                    )
                })?;
            let typed = codec
                .decode_with_defaults(self.context, &text)
                .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
            let text = codec
                .encode(self.context, typed)
                .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
            necoherence::exact_json::parse_json_text(&text).map_err(|cause| {
                wire_failure(
                    identity,
                    wire::WireFailure::local(identity, "parameters", "json", "encoded parameters")
                        .with_source(adapter::ParseJsonFailure(cause)),
                )
            })?
        };
        let allowed: &[&str] = match &params_descriptor {
            Some(descriptor) => descriptor.field_names,
            None => &[],
        };
        let mut query = Vec::new();
        if let JsonValue::Obj(fields) = &parameters {
            for (name, value) in fields {
                if selection != OperationSelection::BlueskyVideoUpload
                    && !allowed.contains(&name.as_str())
                {
                    continue;
                }
                query.push((name.clone(), query_value(identity, value)?));
            }
        }
        let kind = adapter::type_descriptor(&operation.input.type_id)
            .map_err(|cause| {
                runtime_failure(
                    identity,
                    ExecutionPhase::Codec,
                    adapter::AdapterRuntimeFailure::Load(cause),
                )
            })?
            .ok_or_else(|| {
                policy_failure(identity, ExecutionPhase::Codec, PolicyFailure::Projection)
            })?;
        let body = match (kind.kind, input.body) {
            ("Unit", InputBody::Empty) => XrpcBody::Absent,
            ("RawBody", InputBody::Binary { media_type, bytes }) => {
                let encoding = operation.input.encoding.as_deref().ok_or_else(|| {
                    policy_failure(identity, ExecutionPhase::Codec, PolicyFailure::Projection)
                })?;
                if !wire::mime_matches(encoding, media_type) {
                    return Err(wire_failure(
                        identity,
                        wire::WireFailure::local(
                            identity,
                            "input",
                            "content-type-mismatch",
                            media_type,
                        ),
                    ));
                }
                XrpcBody::Encoded {
                    media_type: media_type.into(),
                    bytes: bytes.to_vec(),
                }
            }
            (kind, InputBody::Json(value))
                if kind != "Unit"
                    && kind != "RawBody"
                    && operation.input.encoding.as_deref() == Some("application/json") =>
            {
                let codec = self.codec(identity, &operation.input.type_id)?;
                let text = necoherence::semantic_codegen_runtime::encode_json(&value).map_err(
                    |cause| {
                        wire_failure(
                            identity,
                            wire::WireFailure::local(identity, "input", "json", "serialization")
                                .with_source(cause),
                        )
                    },
                )?;
                let value = codec
                    .decode(self.context, &text)
                    .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
                let text = codec
                    .encode(self.context, value)
                    .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
                XrpcBody::Encoded {
                    media_type: "application/json".into(),
                    bytes: text.into_bytes(),
                }
            }
            _ => {
                return Err(wire_failure(
                    identity,
                    wire::WireFailure::local(
                        identity,
                        "input",
                        "body_encoding",
                        "input body variant",
                    ),
                ))
            }
        };
        Ok(EncodedInput {
            parameters,
            query,
            body,
        })
    }
    pub fn execute(
        &self,
        selection: OperationSelection,
        input: OperationInput<'_>,
        execution: &mut ExecutionContext<'_>,
    ) -> Result<OperationResponse, SdkFailure> {
        let identity = selection.identity();
        let contract = self.contract(selection)?;
        let encoded = self.encode(selection, &contract, input)?;
        let oauth_entry = match &mut execution.authority {
            ExecutionAuthority::OAuth {
                http,
                store,
                control,
            } => Some(
                oauth::resource_entry(http, *store, control.clone()).map_err(|cause| {
                    SdkFailure::new(
                        identity,
                        ExecutionPhase::Preflight,
                        SdkFailureKind::OAuth,
                        SdkCause::OAuth(cause),
                    )
                })?,
            ),
            _ => None,
        };
        let credential = match &execution.authority {
            ExecutionAuthority::Anonymous(_) => CredentialView::Anonymous,
            ExecutionAuthority::Bearer { session, .. } => {
                CredentialView::Bearer(session, SessionTokenPurpose::Access)
            }
            ExecutionAuthority::BearerRefresh { grant, .. } => {
                CredentialView::Bearer(grant.session(), SessionTokenPurpose::Refresh)
            }
            ExecutionAuthority::Service {
                credential,
                now_seconds,
                ..
            } => CredentialView::Service(credential, *now_seconds),
            ExecutionAuthority::OAuth { .. } => CredentialView::OAuth(
                oauth_entry
                    .as_ref()
                    .ok_or_else(|| {
                        policy_failure(
                            identity,
                            ExecutionPhase::Preflight,
                            PolicyFailure::Credential,
                        )
                    })?
                    .session(),
            ),
        };
        let issuer_binding = match credential {
            CredentialView::Bearer(session, _) | CredentialView::OAuth(session) => {
                Some(session.binding().clone())
            }
            CredentialView::Anonymous | CredentialView::Service(_, _) => None,
        };
        let length = match &encoded.body {
            XrpcBody::Absent => 0,
            XrpcBody::Encoded { bytes, .. } => bytes.len(),
        };
        let is_refresh = matches!(
            execution.authority,
            ExecutionAuthority::BearerRefresh { .. }
        );
        let exchange_op = if identity == "com.atproto.server.deleteSession" {
            crate::refresh_exchange::ExchangeOperation::DeleteSession
        } else {
            crate::refresh_exchange::ExchangeOperation::RefreshSession
        };
        let CheckedRequest { headers } = self
            .policy
            .check(
                selection,
                &execution.route,
                credential,
                &encoded.parameters,
                length,
                contract.operation.output.encoding.as_deref(),
            )
            .map_err(|cause| {
                let failure = policy_failure(identity, ExecutionPhase::Preflight, cause.clone());
                if is_refresh {
                    let not_sent_cause = match cause {
                        PolicyFailure::Token | PolicyFailure::Credential => {
                            crate::refresh_exchange::NotSentCause::MissingCredential
                        }
                        PolicyFailure::Origin => {
                            crate::refresh_exchange::NotSentCause::InvalidEndpoint
                        }
                        _ => crate::refresh_exchange::NotSentCause::InvalidRequest,
                    };
                    wrap_refresh_sdk_failure(
                        failure,
                        RefreshFailureOutcome::NotSent(crate::refresh_exchange::NotSentFailure {
                            operation: exchange_op,
                            cause: not_sent_cause,
                        }),
                    )
                } else {
                    failure
                }
            })?;
        let nsid = match Nsid::new(identity) {
            Ok(nsid) => nsid,
            Err(err) => {
                let _err = err;
                let failure = policy_failure(
                    identity,
                    ExecutionPhase::Wire,
                    PolicyFailure::UnknownOperation,
                );
                return Err(if is_refresh {
                    wrap_refresh_sdk_failure(
                        failure,
                        RefreshFailureOutcome::NotSent(crate::refresh_exchange::NotSentFailure {
                            operation: exchange_op,
                            cause: crate::refresh_exchange::NotSentCause::InvalidRequest,
                        }),
                    )
                } else {
                    failure
                });
            }
        };
        let origin = execution
            .route
            .origin()
            .as_url()
            .origin()
            .ascii_serialization();
        if let ExecutionAuthority::BearerRefresh { executor, grant } = &mut execution.authority {
            let mut transport = crate::refresh_exchange::ExecutorTransport(&mut **executor);
            let dispatched = crate::refresh_exchange::dispatch_checked_refresh_xrpc(
                exchange_op,
                &execution.route,
                &mut transport,
                grant.session(),
                CheckedRequest { headers },
                encoded.query,
                encoded.body,
            )
            .map_err(|err| match err {
                crate::refresh_exchange::DispatchedError::BeforeSend {
                    cause,
                    policy: Some(policy_cause),
                    ..
                } => wrap_refresh_sdk_failure(
                    policy_failure(identity, ExecutionPhase::Wire, policy_cause),
                    RefreshFailureOutcome::NotSent(crate::refresh_exchange::NotSentFailure {
                        operation: exchange_op,
                        cause,
                    }),
                ),
                crate::refresh_exchange::DispatchedError::BeforeSend {
                    cause,
                    xrpc: Some(xrpc_cause),
                    ..
                } => wrap_refresh_sdk_failure(
                    SdkFailure::new(
                        identity,
                        ExecutionPhase::Wire,
                        SdkFailureKind::Xrpc,
                        SdkCause::Xrpc(xrpc_cause),
                    ),
                    RefreshFailureOutcome::NotSent(crate::refresh_exchange::NotSentFailure {
                        operation: exchange_op,
                        cause,
                    }),
                ),
                crate::refresh_exchange::DispatchedError::BeforeSend { cause, .. } => {
                    wrap_refresh_sdk_failure(
                        policy_failure(
                            identity,
                            ExecutionPhase::Wire,
                            match cause {
                                crate::refresh_exchange::NotSentCause::MissingCredential
                                | crate::refresh_exchange::NotSentCause::RefreshConsumed => {
                                    PolicyFailure::Token
                                }
                                crate::refresh_exchange::NotSentCause::InvalidEndpoint => {
                                    PolicyFailure::Origin
                                }
                                _ => PolicyFailure::UnknownOperation,
                            },
                        ),
                        RefreshFailureOutcome::NotSent(crate::refresh_exchange::NotSentFailure {
                            operation: exchange_op,
                            cause,
                        }),
                    )
                }
                crate::refresh_exchange::DispatchedError::Execution { outcome, failure } => {
                    let refresh_outcome = match outcome {
                        crate::refresh_exchange::RefreshExchange::NotSent(f) => {
                            RefreshFailureOutcome::NotSent(f)
                        }
                        crate::refresh_exchange::RefreshExchange::Rejected(r) => {
                            RefreshFailureOutcome::Rejected(r)
                        }
                        crate::refresh_exchange::RefreshExchange::Unknown(u) => {
                            RefreshFailureOutcome::Unknown(u)
                        }
                        crate::refresh_exchange::RefreshExchange::Accepted(_) => {
                            RefreshFailureOutcome::Unknown(
                                crate::refresh_exchange::UnknownFailure {
                                    operation: exchange_op,
                                    cause: crate::refresh_exchange::UnknownCause::TransportFailed,
                                },
                            )
                        }
                    };
                    wrap_refresh_sdk_failure(
                        SdkFailure::new(
                            identity,
                            ExecutionPhase::Dispatch,
                            SdkFailureKind::Network,
                            SdkCause::Execution(failure),
                        )
                        .at_server(&origin),
                        refresh_outcome,
                    )
                }
            })?;
            let execution_record = dispatched.execution.ok_or_else(|| {
                wrap_refresh_sdk_failure(
                    policy_failure(
                        identity,
                        ExecutionPhase::Dispatch,
                        PolicyFailure::Credential,
                    ),
                    RefreshFailureOutcome::Unknown(crate::refresh_exchange::UnknownFailure {
                        operation: exchange_op,
                        cause: crate::refresh_exchange::UnknownCause::TransportFailed,
                    }),
                )
            })?;
            return self
                .classify(
                    identity,
                    &nsid,
                    &origin,
                    &contract,
                    ExecutionEvidence::Network(Box::new(execution_record)),
                    issuer_binding,
                )
                .map_err(|failure| {
                    let refresh_outcome = match dispatched.outcome {
                        crate::refresh_exchange::RefreshExchange::NotSent(f) => {
                            RefreshFailureOutcome::NotSent(f)
                        }
                        crate::refresh_exchange::RefreshExchange::Rejected(r) => {
                            RefreshFailureOutcome::Rejected(r)
                        }
                        crate::refresh_exchange::RefreshExchange::Unknown(u) => {
                            RefreshFailureOutcome::Unknown(u)
                        }
                        crate::refresh_exchange::RefreshExchange::Accepted(_) => {
                            RefreshFailureOutcome::Unknown(
                                crate::refresh_exchange::UnknownFailure {
                                    operation: exchange_op,
                                    cause:
                                        crate::refresh_exchange::UnknownCause::InvalidResponseSchema,
                                },
                            )
                        }
                    };
                    wrap_refresh_sdk_failure(failure.at_server(&origin), refresh_outcome)
                });
        }
        let method = if contract.operation.method == "GET" {
            XrpcMethod::Query
        } else {
            XrpcMethod::Procedure
        };
        let request = XrpcRequest::new(nsid.clone(), method, encoded.query, encoded.body, headers)
            .map_err(|cause| {
                SdkFailure::new(
                    identity,
                    ExecutionPhase::Wire,
                    SdkFailureKind::Xrpc,
                    SdkCause::Xrpc(cause),
                )
            })?;
        let instruction = neco_atproto_xrpc::build_wire(&origin, &request).map_err(|cause| {
            SdkFailure::new(
                identity,
                ExecutionPhase::Wire,
                SdkFailureKind::Xrpc,
                SdkCause::Xrpc(cause),
            )
        })?;
        let evidence = match &mut execution.authority {
            ExecutionAuthority::Anonymous(executor)
            | ExecutionAuthority::Bearer { executor, .. }
            | ExecutionAuthority::Service { executor, .. } => {
                let endpoint =
                    neco_atproto_xrpc::XrpcOrigin::parse_for(executor.endpoint(), identity)
                        .map_err(|cause| {
                            SdkFailure::new(
                                identity,
                                ExecutionPhase::Dispatch,
                                SdkFailureKind::Xrpc,
                                SdkCause::Xrpc(cause),
                            )
                        })?;
                if endpoint.as_url().origin() != execution.route.origin().as_url().origin() {
                    return Err(policy_failure(
                        identity,
                        ExecutionPhase::Dispatch,
                        PolicyFailure::Origin,
                    ));
                }
                ExecutionEvidence::Network(Box::new(
                    executor.execute(identity, instruction).map_err(|cause| {
                        SdkFailure::new(
                            identity,
                            ExecutionPhase::Dispatch,
                            SdkFailureKind::Network,
                            SdkCause::Execution(cause),
                        )
                        .at_server(&origin)
                    })?,
                ))
            }
            ExecutionAuthority::OAuth { http, store, .. } => {
                let headers = instruction
                    .headers
                    .into_iter()
                    .map(|header| {
                        let value = match String::from_utf8(header.value) {
                            Ok(value) => value,
                            Err(err) => {
                                let _err = err;
                                return Err(policy_failure(
                                    identity,
                                    ExecutionPhase::Wire,
                                    PolicyFailure::ProtectedHeader,
                                ));
                            }
                        };
                        Ok((header.name, value))
                    })
                    .collect::<Result<Vec<_>, SdkFailure>>()?;
                let body = instruction.body;
                let target = match crate::http_url::HttpUrl::parse(&instruction.target) {
                    Ok(target) => target,
                    Err(err) => {
                        let _err = err;
                        return Err(policy_failure(
                            identity,
                            ExecutionPhase::Wire,
                            PolicyFailure::Origin,
                        ));
                    }
                };
                let request = oauth::OAuthResourceRequest::new(
                    http.network(),
                    &instruction.method,
                    target,
                    headers,
                    body,
                )
                .map_err(|cause| {
                    SdkFailure::new(
                        identity,
                        ExecutionPhase::Wire,
                        SdkFailureKind::OAuth,
                        SdkCause::OAuth(cause),
                    )
                })?;
                ExecutionEvidence::OAuth(
                    oauth::resource_checked(
                        http,
                        *store,
                        request,
                        oauth_entry.ok_or_else(|| {
                            policy_failure(
                                identity,
                                ExecutionPhase::Dispatch,
                                PolicyFailure::Credential,
                            )
                        })?,
                    )
                    .map_err(|lower| {
                        let failure = SdkFailure::new(
                            identity,
                            ExecutionPhase::Dispatch,
                            SdkFailureKind::OAuth,
                            SdkCause::OAuth(lower.cause),
                        );
                        match lower.observation {
                            Some(response) => failure.observed(ExecutionEvidence::OAuth(response)),
                            None => failure,
                        }
                    })?,
                )
            }
            ExecutionAuthority::BearerRefresh { .. } => {
                return Err(policy_failure(
                    identity,
                    ExecutionPhase::Dispatch,
                    PolicyFailure::Credential,
                ));
            }
        };
        self.classify(
            identity,
            &nsid,
            &origin,
            &contract,
            evidence,
            issuer_binding,
        )
        .map_err(|failure| failure.at_server(&origin))
    }
    fn classify(
        &self,
        identity: &str,
        nsid: &Nsid,
        origin: &str,
        contract: &Contract<'_>,
        evidence: ExecutionEvidence,
        issuer_binding: Option<crate::credentials::StoredSessionBinding>,
    ) -> Result<OperationResponse, SdkFailure> {
        let raw = match &evidence {
            ExecutionEvidence::Network(execution) => match &execution.terminal.outcome {
                NetworkOutcome::Response { response, .. } => response.clone(),
                _ => {
                    return Err(SdkFailure::new(
                        identity,
                        ExecutionPhase::Response,
                        SdkFailureKind::Network,
                        SdkCause::Xrpc(neco_atproto_xrpc::XrpcFailure::new(
                            neco_atproto_xrpc::XrpcFailureKind::Transport,
                            identity,
                            origin,
                            "network outcome",
                        )),
                    )
                    .observed(evidence))
                }
            },
            ExecutionEvidence::OAuth(response) => RawHttpResponse {
                status: response.status.into(),
                headers: response
                    .headers
                    .iter()
                    .map(|(name, value)| RawHeaderField {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                body: response.body.clone(),
            },
        };
        let mut remote_kind = SdkFailureKind::Xrpc;
        if let Some(status) = raw
            .status
            .to_u64()
            .and_then(|value| u16::try_from(value).ok())
        {
            if !(200..300).contains(&status) {
                let bytes = &raw.body;
                match wire::decode_error(self.context, identity, status, "", bytes) {
                    Ok(wire::ErrorResponse::Declared { .. }) => {
                        remote_kind = SdkFailureKind::DeclaredRemote
                    }
                    Ok(wire::ErrorResponse::Unknown { .. }) => {
                        remote_kind = SdkFailureKind::UnknownRemote
                    }
                    Ok(wire::ErrorResponse::SchemaViolation { failure, .. }) => {
                        return Err(SdkFailure::new(
                            identity,
                            ExecutionPhase::Response,
                            SdkFailureKind::MalformedRemote,
                            SdkCause::Wire(failure),
                        )
                        .observed(evidence))
                    }
                    Ok(wire::ErrorResponse::NonJson { .. }) => {
                        remote_kind = SdkFailureKind::MalformedRemote
                    }
                    Err(cause) => {
                        return Err(SdkFailure::new(
                            identity,
                            ExecutionPhase::Response,
                            SdkFailureKind::MalformedRemote,
                            SdkCause::Wire(cause),
                        )
                        .observed(evidence))
                    }
                }
            }
        }
        let http = match neco_atproto_xrpc::decode_response(nsid, origin, raw) {
            Ok(response) => response,
            Err(cause) => {
                if cause.kind() != neco_atproto_xrpc::XrpcFailureKind::Remote
                    && matches!(
                        remote_kind,
                        SdkFailureKind::DeclaredRemote | SdkFailureKind::UnknownRemote
                    )
                {
                    remote_kind = SdkFailureKind::MalformedRemote;
                }
                return Err(SdkFailure::new(
                    identity,
                    ExecutionPhase::Response,
                    remote_kind,
                    SdkCause::Xrpc(cause),
                )
                .observed(evidence));
            }
        };
        let content_type = http
            .headers()
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .and_then(|(_, value)| std::str::from_utf8(value).ok());
        let output = match wire::decode_output_with_type(
            self.context,
            identity,
            contract.provider_output.as_deref(),
            content_type,
            http.body(),
        ) {
            Ok(wire::WireBody::Empty) => OperationOutput::Empty,
            Ok(wire::WireBody::Json(decoded)) => OperationOutput::Json(decoded),
            Ok(wire::WireBody::Bytes(bytes)) => OperationOutput::Binary {
                media_type: content_type.unwrap_or("").to_owned(),
                bytes: bytes.to_vec(),
            },
            Err(cause) => {
                return Err(SdkFailure::new(
                    identity,
                    ExecutionPhase::Response,
                    SdkFailureKind::Wire,
                    SdkCause::Wire(cause),
                )
                .observed(evidence));
            }
        };
        Ok(OperationResponse {
            operation_identity: identity.into(),
            output,
            http,
            execution: evidence,
            issuer_binding,
        })
    }
    pub fn project<T>(
        &self,
        response: OperationResponse,
        extract: fn(adapter::DecodedValue) -> Result<T, adapter::AdapterRuntimeFailure>,
    ) -> Result<TypedOperationResponse<T>, SdkFailure> {
        let output = match response.output {
            OperationOutput::Json(value) => extract(value).map_err(|cause| {
                runtime_failure(
                    &response.operation_identity,
                    ExecutionPhase::Projection,
                    cause,
                )
            }),
            _ => Err(policy_failure(
                &response.operation_identity,
                ExecutionPhase::Projection,
                PolicyFailure::OutputContract,
            )),
        };
        let output = match output {
            Ok(output) => output,
            Err(cause) => return Err(cause.observed(response.execution)),
        };
        Ok(TypedOperationResponse {
            operation_identity: response.operation_identity,
            output,
            http: response.http,
            execution: response.execution,
            issuer_binding: response.issuer_binding,
        })
    }
    pub fn project_empty(
        &self,
        response: OperationResponse,
    ) -> Result<TypedOperationResponse<()>, SdkFailure> {
        if !matches!(response.output, OperationOutput::Empty) {
            return Err(policy_failure(
                &response.operation_identity,
                ExecutionPhase::Projection,
                PolicyFailure::OutputContract,
            )
            .observed(response.execution));
        }
        Ok(TypedOperationResponse {
            operation_identity: response.operation_identity,
            output: (),
            http: response.http,
            execution: response.execution,
            issuer_binding: response.issuer_binding,
        })
    }
    pub fn project_binary(
        &self,
        response: OperationResponse,
    ) -> Result<TypedOperationResponse<BinaryOutput>, SdkFailure> {
        let OperationOutput::Binary { media_type, bytes } = response.output else {
            return Err(policy_failure(
                &response.operation_identity,
                ExecutionPhase::Projection,
                PolicyFailure::OutputContract,
            )
            .observed(response.execution));
        };
        Ok(TypedOperationResponse {
            operation_identity: response.operation_identity,
            output: BinaryOutput { media_type, bytes },
            http: response.http,
            execution: response.execution,
            issuer_binding: response.issuer_binding,
        })
    }
}
pub(crate) fn query_value(identity: &str, value: &JsonValue) -> Result<QueryValue, SdkFailure> {
    Ok(match value {
        JsonValue::Str(value) => QueryValue::String(value.clone()),
        JsonValue::Bool(value) => QueryValue::Boolean(*value),
        JsonValue::Int(value) => {
            let parsed = match value.to_string().parse::<i64>() {
                Ok(parsed) => parsed,
                Err(err) => {
                    let _err = err;
                    return Err(policy_failure(
                        identity,
                        ExecutionPhase::Codec,
                        PolicyFailure::QueryInteger,
                    ));
                }
            };
            QueryValue::Integer(parsed)
        }
        JsonValue::Dec(text) => {
            QueryValue::Integer(integral_decimal_i64(text).ok_or_else(|| {
                policy_failure(identity, ExecutionPhase::Codec, PolicyFailure::QueryInteger)
            })?)
        }
        JsonValue::Arr(values) => QueryValue::Repeated(
            values
                .iter()
                .map(|value| query_value(identity, value))
                .collect::<Result<_, _>>()?,
        ),
        _ => {
            return Err(wire_failure(
                identity,
                wire::WireFailure::local(identity, "parameters", "query_scalar", "parameter kind"),
            ))
        }
    })
}

fn integral_decimal_i64(text: &str) -> Option<i64> {
    let (coefficient, exponent) = match text.split_once(['e', 'E']) {
        Some((coefficient, exponent)) => (coefficient, exponent.parse::<i64>().ok()?),
        None => (text, 0),
    };
    let negative = coefficient.starts_with('-');
    let coefficient = coefficient.strip_prefix('-').unwrap_or(coefficient);
    let (integer, fraction) = coefficient.split_once('.').unwrap_or((coefficient, ""));
    let digits = format!("{integer}{fraction}");
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return Some(0);
    }
    let shift = exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?;
    let normalized = if shift < 0 {
        let trailing = usize::try_from(shift.checked_neg()?).ok()?;
        let end = digits.len().checked_sub(trailing)?;
        let tail = digits.get(end..)?;
        if !tail.bytes().all(|byte| byte == b'0') {
            return None;
        }
        digits.get(..end)?.to_owned()
    } else {
        let zeros = usize::try_from(shift).ok()?;
        if digits.len().checked_add(zeros)? > 19 {
            return None;
        }
        format!("{digits}{}", "0".repeat(zeros))
    };
    format!("{}{normalized}", if negative { "-" } else { "" })
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_failure_display_names_operation_server_status_and_error() {
        let identity = "app.bsky.actor.getProfile";
        let origin = "https://pds.example";
        let raw = RawHttpResponse {
            status: 400u16.into(),
            headers: vec![
                RawHeaderField {
                    name: "content-type".into(),
                    value: b"application/json".to_vec(),
                },
                RawHeaderField {
                    name: "authorization".into(),
                    value: b"secret-header".to_vec(),
                },
            ],
            body:
                br#"{"error":"InvalidRequest","message":"actor is invalid","token":"secret-body"}"#
                    .to_vec(),
        };
        let cause = neco_atproto_xrpc::decode_response(&Nsid::new(identity).unwrap(), origin, raw)
            .unwrap_err();
        let failure = SdkFailure::new(
            identity,
            ExecutionPhase::Response,
            SdkFailureKind::UnknownRemote,
            SdkCause::Xrpc(cause),
        );
        assert_eq!(
            failure.to_string(),
            "app.bsky.actor.getProfile Response: UnknownRemote, server https://pds.example, HTTP 400, error InvalidRequest, message actor is invalid"
        );

        let response = neco_atproto_xrpc::decode_response(
            &Nsid::new(identity).unwrap(),
            origin,
            RawHttpResponse {
                status: 200u16.into(),
                headers: Vec::new(),
                body: b"secret-body".to_vec(),
            },
        )
        .unwrap();
        let failure = SdkFailure::new(
            identity,
            ExecutionPhase::Response,
            SdkFailureKind::Wire,
            SdkCause::Xrpc(response.decode_unit().unwrap_err()),
        );
        assert_eq!(
            failure.to_string(),
            "app.bsky.actor.getProfile Response: Wire, server https://pds.example, HTTP 200, cause unit body must be empty"
        );

        let failure = SdkFailure::new(
            identity,
            ExecutionPhase::Response,
            SdkFailureKind::Network,
            SdkCause::Xrpc(neco_atproto_xrpc::XrpcFailure::new(
                neco_atproto_xrpc::XrpcFailureKind::Transport,
                identity,
                origin,
                "network outcome",
            )),
        );
        assert_eq!(
            failure.to_string(),
            "app.bsky.actor.getProfile Response: Network, server https://pds.example"
        );
    }

    #[test]
    fn sdk_failure_source_chains_through_sdk_cause_to_root_error() {
        use std::error::Error;
        let root = neco_sha2::Sha256Error::MessageTooLong {
            processed: 0,
            appended: 1,
            maximum: 0,
        };
        let exec_failure = SdkFailure::new(
            "com.atproto.server.getSession",
            ExecutionPhase::Dispatch,
            SdkFailureKind::Network,
            SdkCause::Execution(neco_atproto_xrpc::ExecutionFailure::InstructionDigest(root)),
        );
        let hop1 = exec_failure.source().expect("SdkCause source");
        assert!(hop1.downcast_ref::<SdkCause>().is_some());
        let hop2 = hop1.source().expect("ExecutionFailure source");
        assert!(hop2
            .downcast_ref::<neco_atproto_xrpc::ExecutionFailure>()
            .is_some());
        let hop3 = hop2.source().expect("Sha256Error source");
        assert_eq!(hop3.downcast_ref::<neco_sha2::Sha256Error>(), Some(&root));

        let policy_err = policy_failure(
            "com.atproto.server.getSession",
            ExecutionPhase::Context,
            PolicyFailure::Origin,
        );
        let hop1 = policy_err.source().expect("SdkCause source");
        let hop2 = hop1.source().expect("PolicyFailure source");
        assert!(matches!(
            hop2.downcast_ref::<PolicyFailure>(),
            Some(PolicyFailure::Origin)
        ));
    }

    #[test]
    fn acquire_service_rejects_out_of_range_exp_before_request() {
        struct CountingExecutor(usize);
        impl OperationExecutor for CountingExecutor {
            fn endpoint(&self) -> &str {
                "https://pds.example"
            }
            fn execute(
                &mut self,
                _operation_id: &str,
                _instruction: necoherence::network_effect::HttpWireInstruction,
            ) -> Result<neco_atproto_xrpc::OperationExecution, neco_atproto_xrpc::ExecutionFailure>
            {
                self.0 += 1;
                Err(neco_atproto_xrpc::ExecutionFailure::UnexpectedStep)
            }
        }

        let client = Client::new().expect("client");
        let session = StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:issuer").expect("did"),
            crate::http_url::HttpUrl::parse("https://pds.example").expect("url"),
            "access".into(),
            None,
        )
        .expect("stored session");
        let mut executor = CountingExecutor(0);
        let route = RouteSelection::new("https://pds.example", crate::RouteRole::PdsAccount)
            .expect("route");
        let mut ctx = ExecutionContext::bearer(route, &mut executor, &session).expect("context");
        let recipient =
            neco_atproto_xrpc::XrpcOrigin::parse("https://recipient.example").expect("origin");
        let err = client
            .acquire_service(
                &mut ctx,
                neco_atproto_core::Did::new("did:plc:aud").expect("did"),
                Nsid::new("com.atproto.repo.uploadBlob").expect("nsid"),
                u64::MAX,
                crate::ServiceTokenPurpose::Service,
                recipient,
            )
            .expect_err("u64::MAX expiry must fail before request");
        assert_eq!(executor.0, 0);
        assert!(matches!(
            err.cause(),
            SdkCause::Policy(PolicyFailure::ExpiryOutOfRange(_))
        ));
    }
}
