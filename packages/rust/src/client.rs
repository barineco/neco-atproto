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
        purpose: SessionTokenPurpose,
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
        purpose: SessionTokenPurpose,
    ) -> Result<Self, SdkFailure> {
        check_endpoint(&route, executor)?;
        if !matches!(session.credential(), SessionCredential::Bearer(_)) {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Credential,
            ));
        }
        if session.binding().resource().origin() != route.origin().as_url().origin() {
            return Err(policy_failure(
                "",
                ExecutionPhase::Context,
                PolicyFailure::Origin,
            ));
        }
        Ok(Self {
            route,
            authority: ExecutionAuthority::Bearer {
                executor,
                session,
                purpose,
            },
        })
    }
    pub fn oauth(
        route: RouteSelection,
        http: &'a mut oauth::OAuthHttpClient,
        store: &'a mut dyn oauth::OAuthSessionStore,
        control: oauth::OAuthExecutionControl,
    ) -> Result<Self, SdkFailure> {
        oauth::metadata::ServerOrigin::parse(http.network(), route.origin().as_url().as_str())
            .map_err(|_| {
                SdkFailure::new(
                    "",
                    ExecutionPhase::Context,
                    SdkFailureKind::Policy,
                    SdkCause::OAuth(oauth::values::invalid(oauth::OAuthPredicate::Resource)),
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
pub enum SdkCause {
    Policy(PolicyFailure),
    Wire(wire::WireFailure),
    Runtime(adapter::RuntimeFailure),
    Xrpc(neco_atproto_xrpc::XrpcFailure),
    Execution(neco_atproto_xrpc::ExecutionFailure),
    OAuth(oauth::OAuthFailure),
    Store(oauth::OAuthStoreFailure),
    LexiconInitialization(crate::LexiconInitializationFailure),
    AdapterInitialization(crate::AdapterInitializationFailure),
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
        }
    }
}
pub struct SdkFailure {
    pub operation_identity: String,
    pub phase: ExecutionPhase,
    pub kind: SdkFailureKind,
    server: Option<String>,
    observation: Option<ExecutionEvidence>,
    cause: SdkCause,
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
            server: None,
            observation: None,
            cause,
        }
    }
    pub fn cause(&self) -> &SdkCause {
        &self.cause
    }
    pub fn observation(&self) -> Option<&ExecutionEvidence> {
        self.observation.as_ref()
    }
    fn at_server(mut self, origin: &str) -> Self {
        self.server = Some(origin.to_owned());
        self
    }
    fn observed(mut self, observation: ExecutionEvidence) -> Self {
        self.observation = Some(observation);
        self
    }
}
impl fmt::Debug for SdkFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdkFailure")
            .field("phase", &self.phase)
            .field("kind", &self.kind)
            .field("cause", &self.cause)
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
        let xrpc = match &self.cause {
            SdkCause::Xrpc(cause) => Some(cause),
            _ => None,
        };
        if let Some(origin) = self.server.as_deref().or_else(|| {
            xrpc.map(|cause| cause.origin())
                .filter(|origin| !origin.is_empty())
        }) {
            write!(f, ", server {origin}")?;
        }
        let response = match &self.observation {
            Some(ExecutionEvidence::Network(execution)) => match &execution.terminal.outcome {
                NetworkOutcome::Response { response, .. } => Some(response),
                _ => None,
            },
            _ => None,
        }
        .or_else(|| xrpc.and_then(|cause| cause.response_observation()));
        if let Some(status) = response.and_then(|response| response.status.to_u64()) {
            write!(f, ", HTTP {status}")?;
        } else if let Some(ExecutionEvidence::OAuth(response)) = &self.observation {
            write!(f, ", HTTP {}", response.status)?;
        }
        if let Some((error, message)) = xrpc.and_then(|cause| cause.remote_error()) {
            write!(f, ", error {error}")?;
            if let Some(message) = message {
                write!(f, ", message {message}")?;
            }
        }
        match &self.cause {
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
                adapter::RuntimeFailure::Validation(
                    necoherence::semantic_validation::ValidationFailure::Value(failure),
                ) => write!(f, ", cause {:?}", failure.condition)?,
                other => write!(f, ", cause codec_failure: {other}")?,
            },
            _ => {}
        }
        Ok(())
    }
}
impl std::error::Error for SdkFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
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
    cause: adapter::RuntimeFailure,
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
        let audience = audience.into();
        let parameters = crate::lexicon::com_atproto_server_getServiceAuth__defs_main_parameters {
            aud: audience.as_str().into(),
            lxm: Some(lxm.as_str().into()),
            exp: Some(expires_at.into()),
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
            &issuer, audience, lxm, expires_at, purpose, recipient, token,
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
        necoherence::exact_json::parse_json_text(&text).map_err(|_| {
            wire_failure(
                identity,
                wire::WireFailure::local(identity, "input", "json", "native encoding"),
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
                    .find(|value| value["identity"].as_str() == Some(output))
                    .and_then(|value| value["type_id"].as_str())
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
        wire::value_codec(type_id).map_err(|_| {
            wire_failure(
                identity,
                wire::WireFailure::local(identity, "codec", "unknown_codec", type_id),
            )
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
                        neco_atproto_core::Did::new(value.clone()).map_err(|_| {
                            policy_failure(
                                identity,
                                ExecutionPhase::Codec,
                                PolicyFailure::ProviderQuery,
                            )
                        })?;
                    }
                }
            }
            input.parameters
        } else if adapter::type_descriptor(&operation.params)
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
            let text = serde_json::to_string(&input.parameters).map_err(|_| {
                wire_failure(
                    identity,
                    wire::WireFailure::local(identity, "parameters", "json", "serialization"),
                )
            })?;
            let typed = codec
                .decode_with_defaults(self.context, &text)
                .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
            let text = codec
                .encode(self.context, typed)
                .map_err(|cause| runtime_failure(identity, ExecutionPhase::Codec, cause))?;
            necoherence::exact_json::parse_json_text(&text).map_err(|_| {
                wire_failure(
                    identity,
                    wire::WireFailure::local(identity, "parameters", "json", "encoded parameters"),
                )
            })?
        };
        let allowed = adapter::type_descriptor(&operation.params)
            .map(|descriptor| descriptor.field_names)
            .unwrap_or(&[]);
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
        let kind = adapter::type_descriptor(&operation.input.type_id).ok_or_else(|| {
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
                let text = serde_json::to_string(&value).map_err(|_| {
                    wire_failure(
                        identity,
                        wire::WireFailure::local(identity, "input", "json", "serialization"),
                    )
                })?;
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
            ExecutionAuthority::Bearer {
                session, purpose, ..
            } => CredentialView::Bearer(session, *purpose),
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
            .map_err(|cause| policy_failure(identity, ExecutionPhase::Preflight, cause))?;
        let nsid = Nsid::new(identity).map_err(|_| {
            policy_failure(
                identity,
                ExecutionPhase::Wire,
                PolicyFailure::UnknownOperation,
            )
        })?;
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
        let origin = execution
            .route
            .origin()
            .as_url()
            .origin()
            .ascii_serialization();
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
                        let value = String::from_utf8(header.value).map_err(|_| {
                            policy_failure(
                                identity,
                                ExecutionPhase::Wire,
                                PolicyFailure::ProtectedHeader,
                            )
                        })?;
                        Ok((header.name, value))
                    })
                    .collect::<Result<Vec<_>, SdkFailure>>()?;
                let body = instruction.body;
                let target = url::Url::parse(&instruction.target).map_err(|_| {
                    policy_failure(identity, ExecutionPhase::Wire, PolicyFailure::Origin)
                })?;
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
        let output_type = contract
            .provider_output
            .as_deref()
            .unwrap_or(&contract.operation.output.type_id);
        let descriptor = adapter::type_descriptor(output_type).ok_or_else(|| {
            policy_failure(
                identity,
                ExecutionPhase::Response,
                PolicyFailure::Projection,
            )
        })?;
        let result = match descriptor.kind {
            "Unit" => http
                .decode_unit()
                .map(|_| OperationOutput::Empty)
                .map_err(SdkCause::Xrpc),
            "RawBody" => {
                let expected = contract.operation.output.encoding.as_deref().unwrap_or("");
                let actual = http.media_type().unwrap_or("");
                if !wire::mime_matches(expected, actual) {
                    Err(SdkCause::Wire(wire::WireFailure::local(
                        identity,
                        "output",
                        "content-type-mismatch",
                        expected,
                    )))
                } else {
                    let media_type = http
                        .headers()
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                        .and_then(|(_, value)| std::str::from_utf8(value).ok())
                        .unwrap_or(actual)
                        .to_owned();
                    http.decode_binary(actual)
                        .map(|bytes| OperationOutput::Binary {
                            media_type,
                            bytes: bytes.to_vec(),
                        })
                        .map_err(SdkCause::Xrpc)
                }
            }
            _ => {
                if http.media_type() != Some("application/json") {
                    Err(SdkCause::Wire(wire::WireFailure::local(
                        identity,
                        "output",
                        "content-type-mismatch",
                        "JSON expected",
                    )))
                } else {
                    let text = std::str::from_utf8(http.body()).map_err(|_| {
                        SdkCause::Wire(wire::WireFailure::local(
                            identity,
                            "output",
                            "utf8",
                            "output bytes",
                        ))
                    });
                    match text {
                        Ok(text) => self
                            .codec(identity, output_type)?
                            .decode_with_defaults(self.context, text)
                            .map(OperationOutput::Json)
                            .map_err(SdkCause::Runtime),
                        Err(cause) => Err(cause),
                    }
                }
            }
        };
        let output = match result {
            Ok(output) => output,
            Err(cause) => {
                return Err(SdkFailure::new(
                    identity,
                    ExecutionPhase::Response,
                    SdkFailureKind::Wire,
                    cause,
                )
                .observed(evidence))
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
        extract: fn(adapter::DecodedValue) -> Result<T, adapter::RuntimeFailure>,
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
        JsonValue::Num(value) => {
            QueryValue::Integer(value.to_string().parse::<i64>().map_err(|_| {
                policy_failure(identity, ExecutionPhase::Codec, PolicyFailure::QueryInteger)
            })?)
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
        if !digits[end..].bytes().all(|byte| byte == b'0') {
            return None;
        }
        digits[..end].to_owned()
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
        assert_eq!(
            hop2.downcast_ref::<PolicyFailure>(),
            Some(&PolicyFailure::Origin)
        );
    }
}
