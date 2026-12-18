use crate::{
    adapter,
    client::{
        Client, ExecutionContext, InputBody, OperationInput, OperationOutput, OperationResponse,
        OperationSelection, SdkCause, SdkFailure, SdkFailureKind,
    },
    credentials::{RefreshState, StoredSession},
    execution_policy::{RouteAuthority, RouteRole, RouteSelection, SessionTokenPurpose},
    goals::{
        self, GoalEngine, GoalExecution, GoalFailure, GoalFailureCause, GoalInputs, GoalOutcome,
        GoalProviderFailure, GoalRequest, GoalResponse, GoalSite, InMemorySiteBoundary, RecipeId,
        RecipeSelection,
    },
    http::xrpc_http_configuration,
    initialize_adapter, lexicon,
    oauth::values::Secret,
    refresh_exchange::{
        ExchangeOperation, ExecutorTransport, NotSentCause, NotSentFailure, RefreshCredential,
        RefreshExchange,
    },
};
use neco_atproto_core::Did;
use neco_atproto_xrpc::{HttpHostAdapter, OperationExecutor};
use necoherence::exact_json::JsonValue;
use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub did: String,
    pub handle: String,
    pub access_jwt: String,
    refresh: Option<RefreshCredential>,
}

impl Session {
    pub fn new(
        did: impl Into<String>,
        handle: impl Into<String>,
        access_jwt: impl Into<String>,
    ) -> Self {
        Self {
            did: did.into(),
            handle: handle.into(),
            access_jwt: access_jwt.into(),
            refresh: None,
        }
    }

    pub fn has_refresh(&self) -> bool {
        self.refresh.is_some()
    }

    pub fn refresh_credential(&self) -> Option<&RefreshCredential> {
        self.refresh.as_ref()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("did", &self.did)
            .field("handle", &self.handle)
            .field("access_jwt", &"<redacted>")
            .field("refresh", &self.refresh.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientSessionFailureKind {
    MissingSession,
    MissingRefreshToken,
    RefreshConsumed,
    RefreshViaRecipeOnly,
    Status,
    Schema,
    Transport,
}

impl ClientSessionFailureKind {
    pub const ALL: &'static [Self] = &[
        Self::MissingSession,
        Self::MissingRefreshToken,
        Self::RefreshConsumed,
        Self::RefreshViaRecipeOnly,
        Self::Status,
        Self::Schema,
        Self::Transport,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingSession => "missing_session",
            Self::MissingRefreshToken => "missing_refresh_token",
            Self::RefreshConsumed => "refresh_consumed",
            Self::RefreshViaRecipeOnly => "refresh_via_recipe_only",
            Self::Status => "status",
            Self::Schema => "schema",
            Self::Transport => "transport",
        }
    }
}

/// ```compile_fail,E0616
/// fn check(f: &neco_atproto::ResponseShapeFailure) { let _ = (&f.operation, &f.kind); }
/// ```
#[derive(Debug)]
pub struct ResponseShapeFailure {
    operation: String,
    kind: crate::wire::ResponseKind,
    detail: &'static str,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl ResponseShapeFailure {
    fn new(
        operation: impl Into<String>,
        kind: crate::wire::ResponseKind,
        detail: &'static str,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            operation: operation.into(),
            kind,
            detail,
            source,
        }
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn kind(&self) -> crate::wire::ResponseKind {
        self.kind
    }
}

impl fmt::Display for ResponseShapeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: unexpected response shape ({}): {}",
            self.operation,
            self.kind.as_str(),
            self.detail
        )
    }
}

impl std::error::Error for ResponseShapeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}

/// ```compile_fail,E0026
/// fn check(err: neco_atproto::ClientFailure) { if let neco_atproto::ClientFailure::ResponseShape { detail, .. } = err { let _ = detail; } }
/// ```
#[derive(Debug)]
pub enum ClientFailure {
    InvalidEndpoint {
        endpoint: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    UnknownOperation(String),
    MissingSession(String),
    MissingRefreshToken(String),
    RefreshConsumed(String),
    RefreshViaRecipeOnly(String),
    InvalidSession {
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    Adapter(crate::AdapterInitializationFailure),
    NeedsInput(goals::GoalNeedsInput),
    Sdk(SdkFailure),
    Goal(GoalFailure),
    Clock(std::time::SystemTimeError),
    ResponseShape(ResponseShapeFailure),
}

impl ClientFailure {
    pub fn session_kind(&self) -> Option<ClientSessionFailureKind> {
        match self {
            Self::MissingSession(_) => Some(ClientSessionFailureKind::MissingSession),
            Self::MissingRefreshToken(_) => Some(ClientSessionFailureKind::MissingRefreshToken),
            Self::RefreshConsumed(_) => Some(ClientSessionFailureKind::RefreshConsumed),
            Self::RefreshViaRecipeOnly(_) => Some(ClientSessionFailureKind::RefreshViaRecipeOnly),
            Self::ResponseShape(_) => Some(ClientSessionFailureKind::Schema),
            Self::Sdk(sdk) => sdk_session_kind(sdk),
            Self::Goal(goal) => goal_session_kind(goal),
            Self::InvalidEndpoint { .. }
            | Self::UnknownOperation(_)
            | Self::InvalidSession { .. }
            | Self::Adapter(_)
            | Self::NeedsInput(_)
            | Self::Clock(_) => None,
        }
    }
}

fn sdk_session_kind(sdk: &SdkFailure) -> Option<ClientSessionFailureKind> {
    if let SdkCause::Refresh { outcome, .. } = sdk.cause() {
        return Some(match outcome {
            crate::client::RefreshFailureOutcome::NotSent(_) => ClientSessionFailureKind::Transport,
            crate::client::RefreshFailureOutcome::Rejected(_) => ClientSessionFailureKind::Status,
            crate::client::RefreshFailureOutcome::Unknown(unknown) => {
                match crate::oauth::slot::UnknownDisposition::from_cause(unknown.cause) {
                    crate::oauth::slot::UnknownDisposition::Transport => {
                        ClientSessionFailureKind::Transport
                    }
                    crate::oauth::slot::UnknownDisposition::Status => {
                        ClientSessionFailureKind::Status
                    }
                    crate::oauth::slot::UnknownDisposition::Schema => {
                        ClientSessionFailureKind::Schema
                    }
                }
            }
        });
    }
    match sdk.kind {
        SdkFailureKind::DeclaredRemote | SdkFailureKind::UnknownRemote => {
            Some(ClientSessionFailureKind::Status)
        }
        SdkFailureKind::MalformedRemote | SdkFailureKind::Wire | SdkFailureKind::Runtime => {
            Some(ClientSessionFailureKind::Schema)
        }
        SdkFailureKind::Network | SdkFailureKind::Xrpc => Some(ClientSessionFailureKind::Transport),
        SdkFailureKind::Initialization
        | SdkFailureKind::Policy
        | SdkFailureKind::OAuth
        | SdkFailureKind::Store => None,
    }
}

fn goal_session_kind(goal: &GoalFailure) -> Option<ClientSessionFailureKind> {
    let provider = match goal.cause() {
        GoalFailureCause::Provider(provider) => Some(provider),
        GoalFailureCause::Execution(exec) => exec.provider(),
        GoalFailureCause::Output(_) => return Some(ClientSessionFailureKind::Schema),
        GoalFailureCause::Preparation(_)
        | GoalFailureCause::Input { .. }
        | GoalFailureCause::Selection(_)
        | GoalFailureCause::Declared(_) => None,
    }?;
    match provider {
        GoalProviderFailure::Sdk(sdk) => sdk_session_kind(sdk),
        GoalProviderFailure::Binding(goals::GoalBindingFailure::MissingSession) => {
            Some(ClientSessionFailureKind::MissingSession)
        }
        GoalProviderFailure::Binding(goals::GoalBindingFailure::MissingRefreshToken(_)) => {
            Some(ClientSessionFailureKind::MissingRefreshToken)
        }
        GoalProviderFailure::Binding(goals::GoalBindingFailure::RefreshConsumed(_)) => {
            Some(ClientSessionFailureKind::RefreshConsumed)
        }
        _ => None,
    }
}

impl fmt::Display for ClientFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint { endpoint, .. } => {
                write!(formatter, "invalid service endpoint: {endpoint}")
            }
            Self::UnknownOperation(operation) => {
                write!(formatter, "unknown AT Protocol operation: {operation}")
            }
            Self::MissingSession(operation) => {
                write!(formatter, "authenticated session required for {operation}")
            }
            Self::MissingRefreshToken(operation) => {
                write!(formatter, "refresh token required for {operation}")
            }
            Self::RefreshConsumed(operation) => {
                write!(formatter, "refresh token already consumed for {operation}")
            }
            Self::RefreshViaRecipeOnly(operation) => {
                write!(
                    formatter,
                    "refresh operation {operation} must be executed via recipe or exchange method"
                )
            }
            Self::InvalidSession { detail, .. } => {
                write!(formatter, "invalid session state: {detail}")
            }
            Self::Adapter(cause) => write!(formatter, "{cause}"),
            Self::NeedsInput(requirements) => {
                write!(formatter, "missing recipe inputs: {requirements:?}")
            }
            Self::Sdk(cause) => write!(formatter, "{cause}"),
            Self::Goal(cause) => write!(formatter, "{cause}"),
            Self::Clock(cause) => write!(formatter, "system clock failure: {cause}"),
            Self::ResponseShape(failure) => write!(formatter, "{failure}"),
        }
    }
}

impl std::error::Error for ClientFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidEndpoint { source, .. } | Self::InvalidSession { source, .. } => source
                .as_deref()
                .map(|error| error as &(dyn std::error::Error + 'static)),
            Self::ResponseShape(failure) => Some(failure),
            Self::Adapter(cause) => Some(cause),
            Self::Sdk(cause) => Some(cause),
            Self::Goal(cause) => Some(cause),
            Self::Clock(cause) => Some(cause),
            Self::UnknownOperation(_)
            | Self::MissingSession(_)
            | Self::MissingRefreshToken(_)
            | Self::RefreshConsumed(_)
            | Self::RefreshViaRecipeOnly(_)
            | Self::NeedsInput(_) => None,
        }
    }
}

enum HeldSession {
    Absent,
    Present {
        session: Session,
        refresh: RefreshState,
    },
}

impl fmt::Debug for HeldSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => formatter.write_str("HeldSession::Absent"),
            Self::Present { session, refresh } => formatter
                .debug_struct("HeldSession::Present")
                .field("session", session)
                .field("refresh", refresh)
                .finish(),
        }
    }
}

impl HeldSession {
    fn access_view(&self) -> Option<&Session> {
        match self {
            Self::Absent => None,
            Self::Present { session, .. } => Some(session),
        }
    }

    fn presence(&self) -> SessionPresence {
        match self {
            Self::Absent => SessionPresence::Absent,
            Self::Present { refresh, .. } => SessionPresence::Present(refresh.into()),
        }
    }
}

/// ```compile_fail,E0499
/// fn check(c: &mut neco_atproto::AtprotoClient) { let a = &mut *c; let b = &mut *c; let _ = (a.login("a", "p"), b.login("a", "p")); }
/// ```
pub struct AtprotoClient {
    endpoint: String,
    session: HeldSession,
    client: Arc<Client>,
}

impl fmt::Debug for AtprotoClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AtprotoClient")
            .field("endpoint", &self.endpoint)
            .field("session", &self.session)
            .finish()
    }
}

impl AtprotoClient {
    pub fn new(endpoint: impl Into<String>) -> Result<Self, ClientFailure> {
        let raw = endpoint.into();
        let normalized = raw.trim_end_matches('/').to_owned();
        if !normalized.starts_with("http://") && !normalized.starts_with("https://") {
            return Err(ClientFailure::InvalidEndpoint {
                endpoint: raw,
                source: None,
            });
        }
        let client = Client::new().map_err(ClientFailure::Sdk)?;
        Ok(Self {
            endpoint: normalized,
            session: HeldSession::Absent,
            client: Arc::new(client),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.access_view()
    }

    pub fn restore_session(self, session: StoredSession) -> Self {
        let did = session.binding().did().as_str().to_owned();
        let access_jwt = session.access_jwt().to_owned();
        let refresh = session.refresh_state().clone();
        Self {
            endpoint: self.endpoint,
            session: HeldSession::Present {
                session: Session::new(did.clone(), did, access_jwt),
                refresh,
            },
            client: self.client,
        }
    }

    pub fn with_bearer(
        self,
        did: impl Into<String>,
        handle: impl Into<String>,
        access_jwt: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: self.endpoint,
            session: HeldSession::Present {
                session: Session::new(did, handle, access_jwt),
                refresh: RefreshState::Unavailable,
            },
            client: self.client,
        }
    }

    pub fn without_session(self) -> Self {
        Self {
            endpoint: self.endpoint,
            session: HeldSession::Absent,
            client: self.client,
        }
    }

    fn default_transport(&self) -> HttpHostAdapter {
        HttpHostAdapter::new(
            &self.endpoint,
            "neco-atproto-client@1",
            xrpc_http_configuration(),
        )
    }

    pub fn refresh_session_exchange(&mut self) -> RefreshExchange<Session> {
        let mut transport = self.default_transport();
        self.refresh_session_exchange_with(&mut transport)
    }

    pub fn refresh_session_exchange_with(
        &mut self,
        executor: &mut dyn OperationExecutor,
    ) -> RefreshExchange<Session> {
        let operation = ExchangeOperation::RefreshSession;
        let (route, stored, old_session, old_secret) =
            match self.prepare_refresh_exchange(operation) {
                Ok(parts) => parts,
                Err(failure) => return RefreshExchange::NotSent(failure),
            };
        let mut transport = ExecutorTransport(executor);
        let exchange =
            self.client
                .refresh_session_exchange_with_handle(route, &mut transport, &stored);
        match exchange {
            RefreshExchange::Accepted((replacement, handle)) => {
                let refresh = replacement.refresh_state().clone();
                let view = Session::new(
                    replacement.binding().did().as_str(),
                    handle,
                    replacement.bearer_access_jwt().unwrap_or(""),
                );
                self.session = HeldSession::Present {
                    session: view.clone(),
                    refresh,
                };
                RefreshExchange::Accepted(view)
            }
            RefreshExchange::NotSent(failure) => {
                self.session = HeldSession::Present {
                    session: old_session,
                    refresh: RefreshState::Available(old_secret),
                };
                RefreshExchange::NotSent(failure)
            }
            RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
            RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
        }
    }

    pub fn delete_session_exchange(&mut self) -> RefreshExchange<()> {
        let mut transport = self.default_transport();
        self.delete_session_exchange_with(&mut transport)
    }

    pub fn delete_session_exchange_with(
        &mut self,
        executor: &mut dyn OperationExecutor,
    ) -> RefreshExchange<()> {
        let operation = ExchangeOperation::DeleteSession;
        let (route, stored, old_session, old_secret) =
            match self.prepare_refresh_exchange(operation) {
                Ok(parts) => parts,
                Err(failure) => return RefreshExchange::NotSent(failure),
            };
        let mut transport = ExecutorTransport(executor);
        let exchange = self
            .client
            .delete_session_exchange(route, &mut transport, &stored);
        match exchange {
            RefreshExchange::Accepted(()) => {
                self.session = HeldSession::Absent;
                RefreshExchange::Accepted(())
            }
            RefreshExchange::NotSent(failure) => {
                self.session = HeldSession::Present {
                    session: old_session,
                    refresh: RefreshState::Available(old_secret),
                };
                RefreshExchange::NotSent(failure)
            }
            RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
            RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
        }
    }

    fn prepare_refresh_exchange(
        &mut self,
        operation: ExchangeOperation,
    ) -> Result<(RouteSelection, StoredSession, Session, Secret), NotSentFailure> {
        let route = match RouteSelection::for_operation(
            operation.as_str(),
            &self.endpoint,
            RouteRole::PdsAccount,
        ) {
            Ok(route) => route,
            Err(_) => {
                return Err(NotSentFailure {
                    operation,
                    cause: NotSentCause::InvalidEndpoint,
                });
            }
        };
        let (old_session, old_secret) = match &self.session {
            HeldSession::Absent => {
                return Err(NotSentFailure {
                    operation,
                    cause: NotSentCause::MissingCredential,
                });
            }
            HeldSession::Present {
                refresh: RefreshState::Unavailable,
                ..
            } => {
                return Err(NotSentFailure {
                    operation,
                    cause: NotSentCause::MissingCredential,
                });
            }
            HeldSession::Present {
                refresh: RefreshState::Consumed,
                ..
            } => {
                return Err(NotSentFailure {
                    operation,
                    cause: NotSentCause::RefreshConsumed,
                });
            }
            HeldSession::Present {
                session,
                refresh: RefreshState::Available(secret),
            } => (session.clone(), secret.clone()),
        };
        let stored = build_stored_session(
            &self.endpoint,
            &old_session,
            &RefreshState::Available(old_secret.clone()),
        )
        .map_err(|err| match err {
            ClientFailure::InvalidEndpoint { .. } => NotSentFailure {
                operation,
                cause: NotSentCause::InvalidEndpoint,
            },
            ClientFailure::MissingSession(_) => NotSentFailure {
                operation,
                cause: NotSentCause::MissingCredential,
            },
            _ => NotSentFailure {
                operation,
                cause: NotSentCause::InvalidRequest,
            },
        })?;
        self.session = HeldSession::Present {
            session: old_session.clone(),
            refresh: RefreshState::Consumed,
        };
        Ok((route, stored, old_session, old_secret))
    }

    pub fn call(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
    ) -> Result<Option<JsonValue>, ClientFailure> {
        let mut transport = self.default_transport();
        self.call_with_executor(operation_id, params, body, &mut transport)
    }

    /// ```compile_fail,E0599
    /// fn check(c: &neco_atproto::AtprotoClient) { let _ = c.call_typed::<()>("x", None, None); }
    /// ```
    pub fn call_with_executor(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<Option<JsonValue>, ClientFailure> {
        let response = self.execute_operation(operation_id, params, body, executor)?;
        match response.output {
            OperationOutput::Empty => Ok(None),
            OperationOutput::Json(decoded) => Ok(Some(decoded.into_json())),
            OperationOutput::Binary { .. } => {
                Err(ClientFailure::ResponseShape(ResponseShapeFailure::new(
                    response.operation_identity,
                    crate::wire::ResponseKind::Schema,
                    "expected JSON or empty output",
                    None,
                )))
            }
        }
    }

    fn execute_operation(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<OperationResponse, ClientFailure> {
        let static_id = static_operation_id(operation_id)?;
        if uses_refresh_auth_route(self.client.policy(), static_id) {
            return Err(ClientFailure::RefreshViaRecipeOnly(static_id.to_owned()));
        }
        let (authority, role) = self.select_route(static_id)?;
        let route =
            RouteSelection::for_operation(static_id, &self.endpoint, role).map_err(|source| {
                ClientFailure::InvalidEndpoint {
                    endpoint: self.endpoint.clone(),
                    source: Some(Box::new(source)),
                }
            })?;
        let stored = match authority {
            RouteAuthority::Access => Some(self.held_stored_session(static_id)?),
            _ => None,
        };
        let mut context = match authority {
            RouteAuthority::Anonymous => {
                ExecutionContext::anonymous(route, executor).map_err(ClientFailure::Sdk)?
            }
            RouteAuthority::Access => ExecutionContext::bearer(
                route,
                executor,
                stored
                    .as_ref()
                    .ok_or_else(|| ClientFailure::MissingSession(static_id.to_owned()))?,
            )
            .map_err(ClientFailure::Sdk)?,
            RouteAuthority::Refresh => {
                return Err(ClientFailure::RefreshViaRecipeOnly(static_id.to_owned()));
            }
            _ => return Err(ClientFailure::MissingSession(static_id.to_owned())),
        };
        let input = OperationInput {
            parameters: params.unwrap_or_else(|| JsonValue::Obj(Vec::new())),
            body: match body {
                Some(value) => InputBody::Json(value),
                None => InputBody::Empty,
            },
        };
        self.client
            .execute(OperationSelection::Lexicon(static_id), input, &mut context)
            .map_err(client_failure_from_sdk)
    }

    fn execute_typed<T: lexicon::WireValue + 'static>(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<T, ClientFailure> {
        let response = self.execute_operation(operation_id, params, body, executor)?;
        let typed = self
            .client
            .project(response, adapter::extract::<T>)
            .map_err(client_failure_from_sdk)?;
        Ok(typed.output)
    }

    pub fn run_recipe(
        &mut self,
        recipe: RecipeId,
        inputs: GoalInputs,
    ) -> Result<GoalResponse, ClientFailure> {
        let engine = GoalEngine::new(&self.client).map_err(ClientFailure::Goal)?;
        let existing_handle = self.session().map(|s| (s.did.clone(), s.handle.clone()));
        let mut working_session = match &self.session {
            HeldSession::Present { .. } => Some(self.held_stored_session("run_recipe")?),
            HeldSession::Absent => None,
        };
        let mut service = None;
        let mut boundary = InMemorySiteBoundary::new();
        let now_seconds = current_unix_seconds()?;
        let sites = recipe.sites();
        let mut adapters: Vec<HttpHostAdapter> = sites
            .iter()
            .map(|_| {
                HttpHostAdapter::new(
                    &self.endpoint,
                    "neco-atproto-client-recipe@1",
                    xrpc_http_configuration(),
                )
            })
            .collect();
        let presence = match &self.session {
            HeldSession::Absent if recipe.installs_session() => {
                SessionPresence::Present(RefreshTokenPresence::Unavailable)
            }
            other => other.presence(),
        };
        let mut execution = GoalExecution::new(
            &mut working_session,
            &mut service,
            &mut boundary,
            now_seconds,
        );
        for (site, adapter) in sites.iter().zip(adapters.iter_mut()) {
            let (authority, role) =
                select_route_for(self.client.policy(), site.operation, presence)?;
            let route = RouteSelection::for_operation(site.operation, &self.endpoint, role)
                .map_err(|source| ClientFailure::InvalidEndpoint {
                    endpoint: self.endpoint.clone(),
                    source: Some(Box::new(source)),
                })?;
            let bound = match authority {
                RouteAuthority::Anonymous => {
                    GoalSite::anonymous(route, adapter).map_err(ClientFailure::Sdk)?
                }
                RouteAuthority::Access => {
                    GoalSite::bearer(route, adapter, SessionTokenPurpose::Access)
                        .map_err(ClientFailure::Sdk)?
                }
                RouteAuthority::Refresh => {
                    GoalSite::bearer(route, adapter, SessionTokenPurpose::Refresh)
                        .map_err(ClientFailure::Sdk)?
                }
                _ => return Err(ClientFailure::MissingSession(site.operation.to_owned())),
            };
            execution.bind(recipe, site.id, bound);
        }
        let outcome = engine.execute(
            GoalRequest {
                goal: recipe.goal(),
                recipe: RecipeSelection::Explicit(recipe),
                inputs,
            },
            &mut execution,
        );
        drop(execution);
        let receipt_handle = match &outcome {
            GoalOutcome::Completed(response) => extract_handle_from_receipts(&response.receipts),
            GoalOutcome::Failed(failure) => extract_handle_from_receipts(failure.receipts()),
            GoalOutcome::NeedsInput(_) => None,
        };
        self.session = match working_session {
            None => HeldSession::Absent,
            Some(stored) => {
                let did = stored.binding().did().as_str().to_owned();
                let handle = receipt_handle
                    .or_else(|| {
                        existing_handle
                            .filter(|(old_did, _)| old_did == &did)
                            .map(|(_, h)| h)
                    })
                    .unwrap_or_else(|| did.clone());
                let refresh = stored.refresh_state().clone();
                HeldSession::Present {
                    session: Session::new(did, handle, stored.access_jwt()),
                    refresh,
                }
            }
        };
        match outcome {
            GoalOutcome::Completed(response) => Ok(response),
            GoalOutcome::Failed(failure) => Err(ClientFailure::Goal(failure)),
            GoalOutcome::NeedsInput(requirements) => Err(ClientFailure::NeedsInput(requirements)),
        }
    }

    pub fn login(&mut self, identifier: &str, password: &str) -> Result<&Session, ClientFailure> {
        let mut transport = self.default_transport();
        self.login_with_executor(identifier, password, &mut transport)
    }

    pub fn login_with_executor(
        &mut self,
        identifier: &str,
        password: &str,
        executor: &mut dyn OperationExecutor,
    ) -> Result<&Session, ClientFailure> {
        let body = JsonValue::Obj(vec![
            (
                "identifier".to_owned(),
                JsonValue::Str(identifier.to_owned()),
            ),
            ("password".to_owned(), JsonValue::Str(password.to_owned())),
        ]);
        let output = self
            .call_with_executor(
                "com.atproto.server.createSession",
                None,
                Some(body),
                executor,
            )?
            .ok_or_else(|| {
                ClientFailure::ResponseShape(ResponseShapeFailure::new(
                    "com.atproto.server.createSession",
                    crate::wire::ResponseKind::Schema,
                    "missing createSession payload",
                    None,
                ))
            })?;
        let (session, refresh) = parse_session_with_refresh(&output)?;
        self.session = HeldSession::Present { session, refresh };
        self.session().ok_or(ClientFailure::InvalidSession {
            detail: "login did not install session".to_owned(),
            source: None,
        })
    }

    pub fn get_profile(
        &self,
        actor: &str,
    ) -> Result<lexicon::app_bsky_actor_getProfile__defs_main_output_schema, ClientFailure> {
        let mut transport = self.default_transport();
        self.get_profile_with_executor(actor, &mut transport)
    }

    pub fn get_profile_with_executor(
        &self,
        actor: &str,
        executor: &mut dyn OperationExecutor,
    ) -> Result<lexicon::app_bsky_actor_getProfile__defs_main_output_schema, ClientFailure> {
        let params = JsonValue::Obj(vec![("actor".to_owned(), JsonValue::Str(actor.to_owned()))]);
        self.execute_typed("app.bsky.actor.getProfile", Some(params), None, executor)
    }

    pub fn get_timeline(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema, ClientFailure> {
        let mut transport = self.default_transport();
        self.get_timeline_with_executor(limit, cursor, &mut transport)
    }

    pub fn get_timeline_with_executor(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema, ClientFailure> {
        let mut fields = Vec::new();
        if let Some(limit) = limit {
            fields.push(("limit".to_owned(), JsonValue::Int(limit.into())));
        }
        if let Some(cursor) = cursor {
            fields.push(("cursor".to_owned(), JsonValue::Str(cursor.to_owned())));
        }
        self.execute_typed(
            "app.bsky.feed.getTimeline",
            Some(JsonValue::Obj(fields)),
            None,
            executor,
        )
    }

    pub fn create_post(
        &self,
        text: &str,
        created_at: Option<&str>,
    ) -> Result<lexicon::com_atproto_repo_createRecord__defs_main_output_schema, ClientFailure>
    {
        let mut transport = self.default_transport();
        self.create_post_with_executor(text, created_at, &mut transport)
    }

    pub fn create_post_with_executor(
        &self,
        text: &str,
        created_at: Option<&str>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<lexicon::com_atproto_repo_createRecord__defs_main_output_schema, ClientFailure>
    {
        let session = self.session.access_view().ok_or_else(|| {
            ClientFailure::MissingSession("com.atproto.repo.createRecord".to_owned())
        })?;
        let timestamp = match created_at {
            Some(value) => value.to_owned(),
            None => current_utc_rfc3339()?,
        };
        let record = JsonValue::Obj(vec![
            (
                "$type".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
            ("text".to_owned(), JsonValue::Str(text.to_owned())),
            ("createdAt".to_owned(), JsonValue::Str(timestamp)),
        ]);
        let body = JsonValue::Obj(vec![
            ("repo".to_owned(), JsonValue::Str(session.did.clone())),
            (
                "collection".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
            ("record".to_owned(), record),
        ]);
        self.execute_typed("com.atproto.repo.createRecord", None, Some(body), executor)
    }

    pub fn get_post_thread(
        &self,
        uri: &str,
        depth: Option<u64>,
    ) -> Result<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema, ClientFailure> {
        let mut transport = self.default_transport();
        self.get_post_thread_with_executor(uri, depth, &mut transport)
    }

    pub fn get_post_thread_with_executor(
        &self,
        uri: &str,
        depth: Option<u64>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema, ClientFailure> {
        let mut fields = vec![("uri".to_owned(), JsonValue::Str(uri.to_owned()))];
        if let Some(depth) = depth {
            fields.push(("depth".to_owned(), JsonValue::Int(depth.into())));
        }
        self.execute_typed(
            "app.bsky.feed.getPostThread",
            Some(JsonValue::Obj(fields)),
            None,
            executor,
        )
    }

    fn select_route(
        &self,
        operation_id: &str,
    ) -> Result<(RouteAuthority, RouteRole), ClientFailure> {
        select_route_for(self.client.policy(), operation_id, self.session.presence())
    }

    fn held_stored_session(&self, operation: &str) -> Result<StoredSession, ClientFailure> {
        match &self.session {
            HeldSession::Absent => Err(ClientFailure::MissingSession(operation.to_owned())),
            HeldSession::Present { session, refresh } => {
                build_stored_session(&self.endpoint, session, refresh)
            }
        }
    }
}

fn build_stored_session(
    endpoint: &str,
    session: &Session,
    refresh: &RefreshState,
) -> Result<StoredSession, ClientFailure> {
    let did = Did::new(session.did.clone()).map_err(|source| ClientFailure::InvalidSession {
        detail: "invalid session DID".to_owned(),
        source: Some(Box::new(source)),
    })?;
    let resource = crate::http_url::HttpUrl::parse(endpoint).map_err(|source| {
        ClientFailure::InvalidEndpoint {
            endpoint: endpoint.to_owned(),
            source: Some(Box::new(source)),
        }
    })?;
    StoredSession::bearer_with_refresh_state(
        did,
        resource,
        session.access_jwt.clone(),
        refresh.clone(),
    )
    .map_err(|source| ClientFailure::InvalidSession {
        detail: source.to_string(),
        source: Some(Box::new(source)),
    })
}

fn extract_handle_from_receipts(receipts: &[goals::SuccessReceipt]) -> Option<String> {
    receipts.iter().rev().find_map(|receipt| {
        if receipt.operation_identity == "com.atproto.server.createSession"
            || receipt.operation_identity == "com.atproto.server.refreshSession"
        {
            receipt
                .http
                .decode_json::<serde_json::Value>()
                .ok()
                .and_then(|value| {
                    value
                        .get("handle")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                })
        } else {
            None
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RefreshTokenPresence {
    Unavailable,
    Available,
    Consumed,
}

impl From<&RefreshState> for RefreshTokenPresence {
    fn from(state: &RefreshState) -> Self {
        match state {
            RefreshState::Unavailable => Self::Unavailable,
            RefreshState::Available(_) => Self::Available,
            RefreshState::Consumed => Self::Consumed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPresence {
    Absent,
    Present(RefreshTokenPresence),
}

fn uses_refresh_auth_route(policy: &crate::ExecutionPolicy, operation_id: &str) -> bool {
    adapter::REFRESH_AUTH_OPERATIONS.contains(&operation_id)
        || !policy
            .route_roles(operation_id, RouteAuthority::Refresh)
            .is_empty()
}

fn select_route_for(
    policy: &crate::ExecutionPolicy,
    operation_id: &str,
    presence: SessionPresence,
) -> Result<(RouteAuthority, RouteRole), ClientFailure> {
    if let Some(refresh_role) = policy
        .route_roles(operation_id, RouteAuthority::Refresh)
        .into_iter()
        .next()
    {
        return match presence {
            SessionPresence::Present(RefreshTokenPresence::Available) => {
                Ok((RouteAuthority::Refresh, refresh_role))
            }
            SessionPresence::Present(RefreshTokenPresence::Unavailable) => {
                Err(ClientFailure::MissingRefreshToken(operation_id.to_owned()))
            }
            SessionPresence::Present(RefreshTokenPresence::Consumed) => {
                Err(ClientFailure::RefreshConsumed(operation_id.to_owned()))
            }
            SessionPresence::Absent => Err(ClientFailure::MissingSession(operation_id.to_owned())),
        };
    }
    if matches!(presence, SessionPresence::Present(_)) {
        if let Some(role) = policy
            .route_roles(operation_id, RouteAuthority::Access)
            .into_iter()
            .next()
        {
            return Ok((RouteAuthority::Access, role));
        }
    }
    if let Some(role) = policy
        .route_roles(operation_id, RouteAuthority::Anonymous)
        .into_iter()
        .next()
    {
        return Ok((RouteAuthority::Anonymous, role));
    }
    Err(ClientFailure::MissingSession(operation_id.to_owned()))
}

fn static_operation_id(operation_id: &str) -> Result<&'static str, ClientFailure> {
    let library = initialize_adapter().map_err(ClientFailure::Adapter)?;
    library
        .operations
        .iter()
        .find(|operation| operation.identity == operation_id)
        .map(|operation| operation.identity.as_str())
        .ok_or_else(|| ClientFailure::UnknownOperation(operation_id.to_owned()))
}

fn client_failure_from_sdk(sdk: SdkFailure) -> ClientFailure {
    if sdk.kind == SdkFailureKind::Wire {
        if let SdkCause::Wire(wire_failure) = sdk.cause() {
            if let Some(kind) = wire_failure.response_kind() {
                let operation = sdk.operation_identity.clone();
                let detail = wire_failure.condition;
                return ClientFailure::ResponseShape(ResponseShapeFailure::new(
                    operation,
                    kind,
                    detail,
                    Some(Box::new(sdk)),
                ));
            }
        }
    }
    ClientFailure::Sdk(sdk)
}

fn parse_session_with_refresh(value: &JsonValue) -> Result<(Session, RefreshState), ClientFailure> {
    let shape_error = |detail, source| {
        ClientFailure::ResponseShape(ResponseShapeFailure::new(
            "com.atproto.server.createSession",
            crate::wire::ResponseKind::Schema,
            detail,
            source,
        ))
    };
    let JsonValue::Obj(fields) = value else {
        return Err(shape_error("session payload must be an object", None));
    };
    let get_str = |key: &str| {
        fields.iter().find_map(|(name, field)| {
            if name == key {
                match field {
                    JsonValue::Str(text) => Some(text.clone()),
                    _ => None,
                }
            } else {
                None
            }
        })
    };
    let did = get_str("did").ok_or_else(|| shape_error("missing session did", None))?;
    let handle = get_str("handle").ok_or_else(|| shape_error("missing session handle", None))?;
    let access_jwt =
        get_str("accessJwt").ok_or_else(|| shape_error("missing session accessJwt", None))?;
    let refresh = match get_str("refreshJwt") {
        Some(token) => {
            let parsed = Secret::parse(token).map_err(|cause| {
                shape_error("invalid session refreshJwt", Some(Box::new(cause)))
            })?;
            RefreshState::Available(parsed)
        }
        None => RefreshState::Unavailable,
    };
    Ok((Session::new(did, handle, access_jwt), refresh))
}

pub(crate) fn current_unix_seconds_at(now: SystemTime) -> Result<u64, ClientFailure> {
    now.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(ClientFailure::Clock)
}

fn current_unix_seconds() -> Result<u64, ClientFailure> {
    current_unix_seconds_at(SystemTime::now())
}

fn current_utc_rfc3339() -> Result<String, ClientFailure> {
    let total_secs = current_unix_seconds()? as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn select_route_for_distinguishes_all_three_session_presence_states() {
        let policy = crate::ExecutionPolicy::new().unwrap();

        let anon_public = select_route_for(
            &policy,
            "com.atproto.identity.resolveHandle",
            SessionPresence::Absent,
        )
        .unwrap();
        assert_eq!(anon_public.0, RouteAuthority::Anonymous);

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.repo.createRecord",
                SessionPresence::Absent,
            ),
            Err(ClientFailure::MissingSession(_))
        ));

        let access_record = select_route_for(
            &policy,
            "com.atproto.repo.createRecord",
            SessionPresence::Present(RefreshTokenPresence::Unavailable),
        )
        .unwrap();
        assert_eq!(access_record.0, RouteAuthority::Access);

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.server.refreshSession",
                SessionPresence::Present(RefreshTokenPresence::Unavailable),
            ),
            Err(ClientFailure::MissingRefreshToken(_))
        ));

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.server.refreshSession",
                SessionPresence::Present(RefreshTokenPresence::Consumed),
            ),
            Err(ClientFailure::RefreshConsumed(_))
        ));

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.server.refreshSession",
                SessionPresence::Absent,
            ),
            Err(ClientFailure::MissingSession(_))
        ));

        let with_refresh = select_route_for(
            &policy,
            "com.atproto.server.refreshSession",
            SessionPresence::Present(RefreshTokenPresence::Available),
        )
        .unwrap();
        assert_eq!(with_refresh.0, RouteAuthority::Refresh);
    }

    #[test]
    fn with_bearer_is_unavailable() {
        let mut client = AtprotoClient::new("http://127.0.0.1:9")
            .unwrap()
            .with_bearer("did:plc:alice", "alice.test", "access-tok");
        assert!(matches!(
            client.session,
            HeldSession::Present {
                refresh: RefreshState::Unavailable,
                ..
            }
        ));
        assert!(!client.session().unwrap().has_refresh());
        let mut executor = UnusedExecutor;
        assert_eq!(
            client
                .refresh_session_exchange_with(&mut executor)
                .map(|_| ()),
            RefreshExchange::NotSent(NotSentFailure {
                operation: ExchangeOperation::RefreshSession,
                cause: NotSentCause::MissingCredential,
            })
        );
    }

    #[test]
    fn client_failure_source_chains_to_underlying_causes() {
        let sdk_err = ClientFailure::Sdk(crate::client::SdkFailure::new(
            "com.atproto.server.getSession",
            crate::client::ExecutionPhase::Context,
            crate::client::SdkFailureKind::Policy,
            crate::client::SdkCause::Policy(crate::execution_policy::PolicyFailure::Origin),
        ));
        let hop1 = sdk_err.source().expect("SdkFailure");
        assert!(hop1.downcast_ref::<SdkFailure>().is_some());
        let hop2 = hop1.source().expect("SdkCause");
        assert!(hop2.downcast_ref::<crate::client::SdkCause>().is_some());
        let hop3 = hop2.source().expect("PolicyFailure");
        assert!(matches!(
            hop3.downcast_ref::<crate::execution_policy::PolicyFailure>(),
            Some(crate::execution_policy::PolicyFailure::Origin)
        ));

        let client = AtprotoClient::new("http://127.0.0.1:9")
            .unwrap()
            .with_bearer("not-a-did", "alice.test", "access-tok");
        let invalid_session = client.held_stored_session("test").unwrap_err();
        assert!(invalid_session
            .source()
            .and_then(|e| e.downcast_ref::<neco_atproto_core::DidError>())
            .is_some());
    }

    #[test]
    fn time_before_epoch_failure_keeps_system_time_source() {
        let before_epoch = UNIX_EPOCH - std::time::Duration::from_secs(1);
        let failure = current_unix_seconds_at(before_epoch).unwrap_err();
        assert!(matches!(failure, ClientFailure::Clock(_)));
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<std::time::SystemTimeError>())
            .is_some());
    }

    struct UnusedExecutor;

    impl OperationExecutor for UnusedExecutor {
        fn endpoint(&self) -> &str {
            "http://127.0.0.1:9"
        }

        fn execute(
            &mut self,
            _operation_id: &str,
            _instruction: necoherence::network_effect::HttpWireInstruction,
        ) -> Result<neco_atproto_xrpc::OperationExecution, neco_atproto_xrpc::ExecutionFailure>
        {
            Err(neco_atproto_xrpc::ExecutionFailure::UnexpectedStep)
        }
    }

    #[test]
    fn exchange_with_maps_missing_and_invalid_session_causes() {
        let mut executor = UnusedExecutor;
        let mut missing = AtprotoClient::new("http://127.0.0.1:9").unwrap();
        assert_eq!(
            missing
                .refresh_session_exchange_with(&mut executor)
                .map(|_| ()),
            RefreshExchange::NotSent(NotSentFailure {
                operation: ExchangeOperation::RefreshSession,
                cause: NotSentCause::MissingCredential,
            })
        );
        assert_eq!(
            missing.delete_session_exchange_with(&mut executor),
            RefreshExchange::NotSent(NotSentFailure {
                operation: ExchangeOperation::DeleteSession,
                cause: NotSentCause::MissingCredential,
            })
        );

        let mut bearer_only = AtprotoClient::new("http://127.0.0.1:9")
            .unwrap()
            .with_bearer(
                "did:plc:abcdefghijklmnopqrstuvwx",
                "alice.test",
                "access-tok",
            );
        assert_eq!(
            bearer_only
                .refresh_session_exchange_with(&mut executor)
                .map(|_| ()),
            RefreshExchange::NotSent(NotSentFailure {
                operation: ExchangeOperation::RefreshSession,
                cause: NotSentCause::MissingCredential,
            })
        );

        let mut restored = AtprotoClient::new("http://127.0.0.1:9")
            .unwrap()
            .restore_session(
                StoredSession::bearer(
                    Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
                    crate::http_url::HttpUrl::parse("http://127.0.0.1:9").unwrap(),
                    "access-tok".into(),
                    Some("refresh-tok".into()),
                )
                .unwrap(),
            );
        assert_eq!(
            restored
                .refresh_session_exchange_with(&mut executor)
                .map(|_| ()),
            RefreshExchange::Unknown(crate::refresh_exchange::UnknownFailure {
                operation: ExchangeOperation::RefreshSession,
                cause: crate::refresh_exchange::UnknownCause::TransportFailed,
            })
        );
        assert_eq!(
            restored
                .refresh_session_exchange_with(&mut executor)
                .map(|_| ()),
            RefreshExchange::NotSent(NotSentFailure {
                operation: ExchangeOperation::RefreshSession,
                cause: NotSentCause::RefreshConsumed,
            })
        );
    }
}
