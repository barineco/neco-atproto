// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use crate::{
    credentials::StoredSession,
    execution_policy::{
        CheckedRequest, CredentialView, ExecutionPolicy, PolicyFailure, RouteSelection,
        SessionTokenPurpose,
    },
    oauth::values::Secret,
    OperationSelection,
};
use neco_atproto_core::{Did, Nsid};
use neco_atproto_xrpc::{
    ExecutionFailure, OperationExecution, OperationExecutor, XrpcBody, XrpcMethod, XrpcOrigin,
    XrpcRequest,
};
use necoherence::{
    exact_json::{parse_json_text, JsonValue},
    network_effect::{
        HostFailure, HostStage, HttpWireInstruction, NetworkOutcome, RawHttpResponse,
    },
};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ExchangeOperation {
    RefreshSession,
    DeleteSession,
    OAuthRefresh,
}

impl ExchangeOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RefreshSession => "com.atproto.server.refreshSession",
            Self::DeleteSession => "com.atproto.server.deleteSession",
            Self::OAuthRefresh => "oauth.refresh",
        }
    }
}

impl fmt::Debug for ExchangeOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RefreshSession => "ExchangeOperation::RefreshSession",
            Self::DeleteSession => "ExchangeOperation::DeleteSession",
            Self::OAuthRefresh => "ExchangeOperation::OAuthRefresh",
        })
    }
}

impl fmt::Display for ExchangeOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NotSentCause {
    MissingCredential,
    RefreshConsumed,
    InvalidEndpoint,
    InvalidRequest,
    UnsupportedUriScheme,
    InvalidHostConfiguration,
    DeadlineControlUnavailable,
    ExecutionStartFailed,
    ConnectFailed,
    CancelledBeforeSend,
    DeadlineBeforeSend,
}

impl NotSentCause {
    fn name(self) -> &'static str {
        match self {
            Self::MissingCredential => "MissingCredential",
            Self::RefreshConsumed => "RefreshConsumed",
            Self::InvalidEndpoint => "InvalidEndpoint",
            Self::InvalidRequest => "InvalidRequest",
            Self::UnsupportedUriScheme => "UnsupportedUriScheme",
            Self::InvalidHostConfiguration => "InvalidHostConfiguration",
            Self::DeadlineControlUnavailable => "DeadlineControlUnavailable",
            Self::ExecutionStartFailed => "ExecutionStartFailed",
            Self::ConnectFailed => "ConnectFailed",
            Self::CancelledBeforeSend => "CancelledBeforeSend",
            Self::DeadlineBeforeSend => "DeadlineBeforeSend",
        }
    }
}

impl fmt::Debug for NotSentCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl fmt::Display for NotSentCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NotSentFailure {
    pub operation: ExchangeOperation,
    pub cause: NotSentCause,
}

impl fmt::Debug for NotSentFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NotSentFailure")
            .field("operation", &self.operation)
            .field("cause", &self.cause)
            .finish()
    }
}

impl fmt::Display for NotSentFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} not sent: {}", self.operation, self.cause)
    }
}

impl std::error::Error for NotSentFailure {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnknownCause {
    TransportFailed,
    TimeoutAfterSend,
    CancelledAfterSend,
    DeadlineAfterSend,
    ServerErrorStatus(u16),
    UnexpectedStatus(u16),
    ResponseBodyLimitExceeded,
    UnsupportedEncoding,
    MalformedResponseBody,
    MissingDpopNonce,
    InvalidResponseSchema,
}

impl fmt::Debug for UnknownCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportFailed => formatter.write_str("TransportFailed"),
            Self::TimeoutAfterSend => formatter.write_str("TimeoutAfterSend"),
            Self::CancelledAfterSend => formatter.write_str("CancelledAfterSend"),
            Self::DeadlineAfterSend => formatter.write_str("DeadlineAfterSend"),
            Self::ServerErrorStatus(status) => write!(formatter, "ServerErrorStatus({status})"),
            Self::UnexpectedStatus(status) => write!(formatter, "UnexpectedStatus({status})"),
            Self::ResponseBodyLimitExceeded => formatter.write_str("ResponseBodyLimitExceeded"),
            Self::UnsupportedEncoding => formatter.write_str("UnsupportedEncoding"),
            Self::MalformedResponseBody => formatter.write_str("MalformedResponseBody"),
            Self::MissingDpopNonce => formatter.write_str("MissingDpopNonce"),
            Self::InvalidResponseSchema => formatter.write_str("InvalidResponseSchema"),
        }
    }
}

impl fmt::Display for UnknownCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TransportFailed => formatter.write_str("transport failed after send"),
            Self::TimeoutAfterSend => formatter.write_str("timeout after send"),
            Self::CancelledAfterSend => formatter.write_str("cancelled after send"),
            Self::DeadlineAfterSend => formatter.write_str("deadline exceeded after send"),
            Self::ServerErrorStatus(status) => write!(formatter, "HTTP {status}"),
            Self::UnexpectedStatus(status) => write!(formatter, "unexpected HTTP {status}"),
            Self::ResponseBodyLimitExceeded => formatter.write_str("response body limit exceeded"),
            Self::UnsupportedEncoding => formatter.write_str("unsupported content encoding"),
            Self::MalformedResponseBody => formatter.write_str("malformed response body"),
            Self::MissingDpopNonce => formatter.write_str("missing or invalid DPoP-Nonce"),
            Self::InvalidResponseSchema => formatter.write_str("invalid response schema"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnknownFailure {
    pub operation: ExchangeOperation,
    pub cause: UnknownCause,
}

impl fmt::Debug for UnknownFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnknownFailure")
            .field("operation", &self.operation)
            .field("cause", &self.cause)
            .finish()
    }
}

impl fmt::Display for UnknownFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} unknown: {}", self.operation, self.cause)
    }
}

impl std::error::Error for UnknownFailure {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OAuthErrorName {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    UnauthorizedClient,
    UnsupportedGrantType,
    InvalidScope,
    InvalidToken,
    InvalidDpopProof,
    UseDpopNonce,
    ExpiredToken,
    AccountTakedown,
    Other,
}

impl OAuthErrorName {
    pub fn from_wire(name: &str) -> Option<Self> {
        if name.is_empty() {
            return None;
        }
        Some(match name {
            "invalid_request" => Self::InvalidRequest,
            "invalid_client" => Self::InvalidClient,
            "invalid_grant" => Self::InvalidGrant,
            "unauthorized_client" => Self::UnauthorizedClient,
            "unsupported_grant_type" => Self::UnsupportedGrantType,
            "invalid_scope" => Self::InvalidScope,
            "invalid_token" => Self::InvalidToken,
            "invalid_dpop_proof" => Self::InvalidDpopProof,
            "use_dpop_nonce" => Self::UseDpopNonce,
            "ExpiredToken" => Self::ExpiredToken,
            "AccountTakedown" => Self::AccountTakedown,
            _ => Self::Other,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidToken => "invalid_token",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::UseDpopNonce => "use_dpop_nonce",
            Self::ExpiredToken => "ExpiredToken",
            Self::AccountTakedown => "AccountTakedown",
            Self::Other => "other",
        }
    }
}

impl fmt::Debug for OAuthErrorName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl fmt::Display for OAuthErrorName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    pub error: Option<OAuthErrorName>,
}

impl fmt::Debug for Rejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Rejection")
            .field("status", &self.status)
            .field("error", &self.error)
            .finish()
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error {
            Some(error) => write!(formatter, "rejected HTTP {} ({error})", self.status),
            None => write!(formatter, "rejected HTTP {}", self.status),
        }
    }
}

impl std::error::Error for Rejection {}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChallengeObservation {
    pub status: u16,
    pub error: Option<OAuthErrorName>,
}

impl fmt::Debug for ChallengeObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChallengeObservation")
            .field("status", &self.status)
            .field("error", &self.error)
            .finish()
    }
}

impl fmt::Display for ChallengeObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error {
            Some(error) => write!(formatter, "challenged again HTTP {} ({error})", self.status),
            None => write!(formatter, "challenged again HTTP {}", self.status),
        }
    }
}

impl std::error::Error for ChallengeObservation {}

/// ```compile_fail,E0603
/// fn build_headers(c: &neco_atproto::refresh_exchange::RefreshCredential) { let _ = neco_atproto::refresh_exchange::build_refresh_authorization_header(c); }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum RefreshExchange<T> {
    NotSent(NotSentFailure),
    Rejected(Rejection),
    Accepted(T),
    Unknown(UnknownFailure),
}

impl<T> RefreshExchange<T> {
    pub fn is_accepted(&self) -> bool {
        matches!(self, Self::Accepted(_))
    }

    pub fn is_not_sent(&self) -> bool {
        matches!(self, Self::NotSent(_))
    }

    pub fn is_rejected(&self) -> bool {
        matches!(self, Self::Rejected(_))
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown(_))
    }

    pub fn accepted(self) -> Option<T> {
        match self {
            Self::Accepted(value) => Some(value),
            _ => None,
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> RefreshExchange<U> {
        match self {
            Self::NotSent(failure) => RefreshExchange::NotSent(failure),
            Self::Rejected(rejection) => RefreshExchange::Rejected(rejection),
            Self::Accepted(value) => RefreshExchange::Accepted(f(value)),
            Self::Unknown(failure) => RefreshExchange::Unknown(failure),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for RefreshExchange<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSent(failure) => formatter.debug_tuple("NotSent").field(failure).finish(),
            Self::Rejected(rejection) => {
                formatter.debug_tuple("Rejected").field(rejection).finish()
            }
            Self::Accepted(value) => formatter.debug_tuple("Accepted").field(value).finish(),
            Self::Unknown(failure) => formatter.debug_tuple("Unknown").field(failure).finish(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ExchangeReport<T> {
    NotChallenged(RefreshExchange<T>),
    Retried(RefreshExchange<T>),
    ChallengedAgain(ChallengeObservation),
}

impl<T> ExchangeReport<T> {
    pub fn accepted(self) -> Option<T> {
        match self {
            Self::NotChallenged(exchange) | Self::Retried(exchange) => exchange.accepted(),
            Self::ChallengedAgain(_) => None,
        }
    }

    pub fn is_not_sent_equivalent(&self) -> bool {
        match self {
            Self::NotChallenged(exchange) | Self::Retried(exchange) => exchange.is_not_sent(),
            Self::ChallengedAgain(_) => true,
        }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> ExchangeReport<U> {
        match self {
            Self::NotChallenged(exchange) => ExchangeReport::NotChallenged(exchange.map(f)),
            Self::Retried(exchange) => ExchangeReport::Retried(exchange.map(f)),
            Self::ChallengedAgain(observation) => ExchangeReport::ChallengedAgain(observation),
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for ExchangeReport<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotChallenged(exchange) => formatter
                .debug_tuple("NotChallenged")
                .field(exchange)
                .finish(),
            Self::Retried(exchange) => formatter.debug_tuple("Retried").field(exchange).finish(),
            Self::ChallengedAgain(observation) => formatter
                .debug_tuple("ChallengedAgain")
                .field(observation)
                .finish(),
        }
    }
}

/// ```compile_fail,E0616
/// fn read_inner(c: &neco_atproto::refresh_exchange::RefreshCredential) { let _ = &c.token; }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshCredential {
    token: String,
}

impl RefreshCredential {
    pub(crate) fn from_response_token(token: String) -> Option<Self> {
        if token.is_empty() || token.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
            return None;
        }
        Some(Self { token })
    }

    pub(crate) fn from_stored_secret(secret: &Secret) -> Self {
        Self {
            token: secret.text().to_owned(),
        }
    }

    pub(crate) fn into_stored_secret(self) -> Result<Secret, crate::oauth::OAuthFailure> {
        Secret::parse(self.token)
    }
}

impl fmt::Debug for RefreshCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshCredential")
            .field("token", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for RefreshCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RefreshCredential(<redacted>)")
    }
}

fn build_refresh_authorization_header(credential: &RefreshCredential) -> (String, Vec<u8>) {
    (
        "Authorization".to_owned(),
        format!("Bearer {}", credential.token).into_bytes(),
    )
}

pub trait ExchangeTransport {
    fn endpoint(&self) -> &str;
    fn execute_exchange(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure>;
}

impl ExchangeTransport for neco_atproto_xrpc::HttpHostAdapter {
    fn endpoint(&self) -> &str {
        OperationExecutor::endpoint(self)
    }

    fn execute_exchange(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        OperationExecutor::execute(self, operation_id, instruction)
    }
}

pub struct ExecutorTransport<'a>(pub &'a mut dyn OperationExecutor);

impl ExchangeTransport for ExecutorTransport<'_> {
    fn endpoint(&self) -> &str {
        self.0.endpoint()
    }

    fn execute_exchange(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        self.0.execute(operation_id, instruction)
    }
}

pub(crate) struct DispatchedExchange {
    pub(crate) outcome: RefreshExchange<RawHttpResponse>,
    pub(crate) execution: Option<OperationExecution>,
}

pub(crate) fn dispatch_checked_refresh_xrpc(
    operation: ExchangeOperation,
    route: &RouteSelection,
    transport: &mut dyn ExchangeTransport,
    session: &StoredSession,
    checked: CheckedRequest,
    query: Vec<(String, neco_atproto_xrpc::QueryValue)>,
    body: XrpcBody,
) -> Result<DispatchedExchange, DispatchedError> {
    let credential = session
        .bearer_refresh_credential()
        .ok_or(DispatchedError::BeforeSend {
            cause: NotSentCause::MissingCredential,
            policy: Some(PolicyFailure::Token),
            xrpc: None,
        })?;
    let mut headers = checked.headers;
    headers.push(build_refresh_authorization_header(&credential));
    let nsid = match Nsid::new(operation.as_str()) {
        Ok(nsid) => nsid,
        Err(err) => {
            let _err = err;
            return Err(DispatchedError::BeforeSend {
                cause: NotSentCause::InvalidRequest,
                policy: Some(PolicyFailure::UnknownOperation),
                xrpc: None,
            });
        }
    };
    let request =
        XrpcRequest::new(nsid, XrpcMethod::Procedure, query, body, headers).map_err(|cause| {
            DispatchedError::BeforeSend {
                cause: NotSentCause::InvalidRequest,
                policy: None,
                xrpc: Some(cause),
            }
        })?;
    let origin = route.origin().as_url().origin().ascii_serialization();
    let instruction = neco_atproto_xrpc::build_wire(&origin, &request).map_err(|cause| {
        DispatchedError::BeforeSend {
            cause: NotSentCause::InvalidRequest,
            policy: None,
            xrpc: Some(cause),
        }
    })?;
    let endpoint =
        XrpcOrigin::parse_for(transport.endpoint(), operation.as_str()).map_err(|cause| {
            DispatchedError::BeforeSend {
                cause: NotSentCause::InvalidEndpoint,
                policy: None,
                xrpc: Some(cause),
            }
        })?;
    if endpoint.as_url().origin() != route.origin().as_url().origin() {
        return Err(DispatchedError::BeforeSend {
            cause: NotSentCause::InvalidEndpoint,
            policy: Some(PolicyFailure::Origin),
            xrpc: None,
        });
    }
    match transport.execute_exchange(operation.as_str(), instruction) {
        Ok(execution) => {
            let outcome = classify_xrpc_execution(operation, &execution);
            Ok(DispatchedExchange {
                outcome,
                execution: Some(execution),
            })
        }
        Err(failure) => {
            let outcome = classify_execution_failure(operation, &failure);
            Err(DispatchedError::Execution { outcome, failure })
        }
    }
}

pub(crate) enum DispatchedError {
    BeforeSend {
        cause: NotSentCause,
        policy: Option<PolicyFailure>,
        xrpc: Option<neco_atproto_xrpc::XrpcFailure>,
    },
    Execution {
        outcome: RefreshExchange<RawHttpResponse>,
        failure: ExecutionFailure,
    },
}

/// ```
/// fn redact(c: &neco_atproto::refresh_exchange::RefreshCredential) -> String { format!("{c:?}") }
/// ```
pub fn exchange_refresh_session(
    policy: &ExecutionPolicy,
    route: &RouteSelection,
    transport: &mut dyn ExchangeTransport,
    session: &StoredSession,
) -> RefreshExchange<StoredSession> {
    exchange_refresh_session_with_handle(policy, route, transport, session)
        .map(|(stored, _)| stored)
}

pub(crate) fn exchange_refresh_session_with_handle(
    policy: &ExecutionPolicy,
    route: &RouteSelection,
    transport: &mut dyn ExchangeTransport,
    session: &StoredSession,
) -> RefreshExchange<(StoredSession, String)> {
    let operation = ExchangeOperation::RefreshSession;
    let Some(credential) = session.bearer_refresh_credential() else {
        return RefreshExchange::NotSent(NotSentFailure {
            operation,
            cause: NotSentCause::MissingCredential,
        });
    };
    let _ = credential;
    let checked = match policy.check(
        OperationSelection::Lexicon(operation.as_str()),
        route,
        CredentialView::Bearer(session, SessionTokenPurpose::Refresh),
        &JsonValue::Obj(Vec::new()),
        0,
        Some("application/json"),
    ) {
        Ok(checked) => checked,
        Err(cause) => {
            return RefreshExchange::NotSent(NotSentFailure {
                operation,
                cause: match cause {
                    PolicyFailure::Token | PolicyFailure::Credential => {
                        NotSentCause::MissingCredential
                    }
                    PolicyFailure::Origin => NotSentCause::InvalidEndpoint,
                    _ => NotSentCause::InvalidRequest,
                },
            });
        }
    };
    let dispatched = match dispatch_checked_refresh_xrpc(
        operation,
        route,
        transport,
        session,
        checked,
        Vec::new(),
        XrpcBody::Absent,
    ) {
        Ok(dispatched) => dispatched,
        Err(DispatchedError::BeforeSend { cause, .. }) => {
            return RefreshExchange::NotSent(NotSentFailure { operation, cause });
        }
        Err(DispatchedError::Execution { outcome, .. }) => {
            return match outcome {
                RefreshExchange::NotSent(failure) => RefreshExchange::NotSent(failure),
                RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
                RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
                RefreshExchange::Accepted(_) => RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::TransportFailed,
                }),
            };
        }
    };
    match dispatched.outcome {
        RefreshExchange::NotSent(failure) => RefreshExchange::NotSent(failure),
        RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
        RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
        RefreshExchange::Accepted(response) => {
            validate_refresh_session_response(operation, &response, session.binding().resource())
        }
    }
}

pub fn exchange_delete_session(
    policy: &ExecutionPolicy,
    route: &RouteSelection,
    transport: &mut dyn ExchangeTransport,
    session: &StoredSession,
) -> RefreshExchange<()> {
    let operation = ExchangeOperation::DeleteSession;
    if session.bearer_refresh_credential().is_none() {
        return RefreshExchange::NotSent(NotSentFailure {
            operation,
            cause: NotSentCause::MissingCredential,
        });
    }
    let checked = match policy.check(
        OperationSelection::Lexicon(operation.as_str()),
        route,
        CredentialView::Bearer(session, SessionTokenPurpose::Refresh),
        &JsonValue::Obj(Vec::new()),
        0,
        None,
    ) {
        Ok(checked) => checked,
        Err(cause) => {
            return RefreshExchange::NotSent(NotSentFailure {
                operation,
                cause: match cause {
                    PolicyFailure::Token | PolicyFailure::Credential => {
                        NotSentCause::MissingCredential
                    }
                    PolicyFailure::Origin => NotSentCause::InvalidEndpoint,
                    _ => NotSentCause::InvalidRequest,
                },
            });
        }
    };
    let dispatched = match dispatch_checked_refresh_xrpc(
        operation,
        route,
        transport,
        session,
        checked,
        Vec::new(),
        XrpcBody::Absent,
    ) {
        Ok(dispatched) => dispatched,
        Err(DispatchedError::BeforeSend { cause, .. }) => {
            return RefreshExchange::NotSent(NotSentFailure { operation, cause });
        }
        Err(DispatchedError::Execution { outcome, .. }) => {
            return match outcome {
                RefreshExchange::NotSent(failure) => RefreshExchange::NotSent(failure),
                RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
                RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
                RefreshExchange::Accepted(_) => RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::TransportFailed,
                }),
            };
        }
    };
    match dispatched.outcome {
        RefreshExchange::NotSent(failure) => RefreshExchange::NotSent(failure),
        RefreshExchange::Rejected(rejection) => RefreshExchange::Rejected(rejection),
        RefreshExchange::Unknown(failure) => RefreshExchange::Unknown(failure),
        RefreshExchange::Accepted(response) => {
            if response.body.is_empty() {
                RefreshExchange::Accepted(())
            } else {
                RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::InvalidResponseSchema,
                })
            }
        }
    }
}

pub(crate) fn classify_xrpc_execution(
    operation: ExchangeOperation,
    execution: &OperationExecution,
) -> RefreshExchange<RawHttpResponse> {
    let started = execution.causal_identity.handle.is_some();
    match &execution.terminal.outcome {
        NetworkOutcome::Response { response, .. } => {
            let Some(status) = response
                .status
                .to_u64()
                .and_then(|value| u16::try_from(value).ok())
            else {
                return RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::MalformedResponseBody,
                });
            };
            if (200..300).contains(&status) {
                RefreshExchange::Accepted(response.clone())
            } else if (400..500).contains(&status) {
                RefreshExchange::Rejected(Rejection {
                    status,
                    error: extract_json_error_name(&response.body),
                })
            } else if (500..600).contains(&status) {
                RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::ServerErrorStatus(status),
                })
            } else {
                RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::UnexpectedStatus(status),
                })
            }
        }
        NetworkOutcome::Failed { failure } => {
            if !started && failure.stage == HostStage::Start {
                match failure.cause {
                    HostFailure::UnsupportedUriScheme => {
                        return RefreshExchange::NotSent(NotSentFailure {
                            operation,
                            cause: NotSentCause::UnsupportedUriScheme,
                        });
                    }
                    HostFailure::InvalidHostConfiguration => {
                        return RefreshExchange::NotSent(NotSentFailure {
                            operation,
                            cause: NotSentCause::InvalidHostConfiguration,
                        });
                    }
                    HostFailure::DeadlineControlUnavailable => {
                        return RefreshExchange::NotSent(NotSentFailure {
                            operation,
                            cause: NotSentCause::DeadlineControlUnavailable,
                        });
                    }
                    HostFailure::ExecutionStartFailed => {
                        return RefreshExchange::NotSent(NotSentFailure {
                            operation,
                            cause: NotSentCause::ExecutionStartFailed,
                        });
                    }
                    _ => {}
                }
            }
            let cause = match failure.cause {
                HostFailure::Timeout { .. } => UnknownCause::TimeoutAfterSend,
                HostFailure::ResponseBodyLimitExceeded => UnknownCause::ResponseBodyLimitExceeded,
                HostFailure::MalformedResponse => UnknownCause::MalformedResponseBody,
                _ => UnknownCause::TransportFailed,
            };
            RefreshExchange::Unknown(UnknownFailure { operation, cause })
        }
        NetworkOutcome::Cancelled => {
            if !started {
                RefreshExchange::NotSent(NotSentFailure {
                    operation,
                    cause: NotSentCause::CancelledBeforeSend,
                })
            } else {
                RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::CancelledAfterSend,
                })
            }
        }
        NetworkOutcome::DeadlineExceeded { .. } => {
            if !started {
                RefreshExchange::NotSent(NotSentFailure {
                    operation,
                    cause: NotSentCause::DeadlineBeforeSend,
                })
            } else {
                RefreshExchange::Unknown(UnknownFailure {
                    operation,
                    cause: UnknownCause::DeadlineAfterSend,
                })
            }
        }
    }
}

fn classify_execution_failure<T>(
    operation: ExchangeOperation,
    failure: &ExecutionFailure,
) -> RefreshExchange<T> {
    match failure {
        ExecutionFailure::InstructionDigest(_) => RefreshExchange::NotSent(NotSentFailure {
            operation,
            cause: NotSentCause::InvalidRequest,
        }),
        ExecutionFailure::Reducer(_)
        | ExecutionFailure::StartedMismatch { .. }
        | ExecutionFailure::Observe { .. }
        | ExecutionFailure::UnexpectedStep => RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::TransportFailed,
        }),
    }
}

pub(crate) fn extract_json_error_name(body: &[u8]) -> Option<OAuthErrorName> {
    let text = std::str::from_utf8(body).ok()?;
    let value = parse_json_text(text).ok()?;
    let JsonValue::Obj(ref fields) = value else {
        return None;
    };
    fields.iter().find_map(|(key, val)| {
        if key == "error" {
            match val {
                JsonValue::Str(ref name) => OAuthErrorName::from_wire(name),
                _ => None,
            }
        } else {
            None
        }
    })
}

fn has_json_content_type(response: &RawHttpResponse) -> bool {
    let values = response
        .headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-type"))
        .collect::<Vec<_>>();
    if values.is_empty() {
        return true;
    }
    values.len() == 1
        && values.first().is_some_and(|field| {
            std::str::from_utf8(&field.value).is_ok_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
            })
        })
}

fn validate_refresh_session_response(
    operation: ExchangeOperation,
    response: &RawHttpResponse,
    resource: &crate::http_url::HttpUrl,
) -> RefreshExchange<(StoredSession, String)> {
    if !has_json_content_type(response) {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::MalformedResponseBody,
        });
    }
    let Ok(text) = std::str::from_utf8(&response.body) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::MalformedResponseBody,
        });
    };
    let Ok(value) = parse_json_text(text) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::MalformedResponseBody,
        });
    };
    let JsonValue::Obj(ref fields) = value else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::InvalidResponseSchema,
        });
    };
    let get_non_empty_str = |key: &str| -> Option<String> {
        fields.iter().find_map(|(name, field)| {
            if name == key {
                match field {
                    JsonValue::Str(text) if !text.is_empty() => Some(text.clone()),
                    _ => None,
                }
            } else {
                None
            }
        })
    };
    let (Some(did_str), Some(handle), Some(access_jwt), Some(refresh_jwt)) = (
        get_non_empty_str("did"),
        get_non_empty_str("handle"),
        get_non_empty_str("accessJwt"),
        get_non_empty_str("refreshJwt"),
    ) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::InvalidResponseSchema,
        });
    };
    let Ok(did) = Did::new(did_str) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::InvalidResponseSchema,
        });
    };
    let Some(refresh_credential) = RefreshCredential::from_response_token(refresh_jwt) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::InvalidResponseSchema,
        });
    };
    let Ok(stored) = StoredSession::bearer_with_refresh_credential(
        did,
        resource.clone(),
        access_jwt,
        Some(refresh_credential),
    ) else {
        return RefreshExchange::Unknown(UnknownFailure {
            operation,
            cause: UnknownCause::InvalidResponseSchema,
        });
    };
    RefreshExchange::Accepted((stored, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_xrpc::CausalIdentity;
    use necoherence::network_effect::{
        AdapterObservation, AttemptChain, AttemptDisposition, AttemptIdentity, AttemptInput,
        AttemptRecord, DeliveredObservation, EffectStatus, HostConfiguration, HostTimeoutCause,
        NetworkHostFailure, NetworkTerminal, UnknownEffectReason,
    };
    use necoherence::request_progression::{ExecutionHandle, RequestIdentity};
    use std::sync::Arc;

    fn sample_execution(
        handle: Option<&str>,
        stage: HostStage,
        cause: HostFailure,
    ) -> OperationExecution {
        let attempt = AttemptIdentity {
            logical: RequestIdentity {
                kind: "com.atproto.server.refreshSession".into(),
                provenance: "test".into(),
                revision: 0u8.into(),
            },
            ordinal: 0u8.into(),
        };
        let input = Arc::new(AttemptInput {
            attempt: attempt.clone(),
            instruction: HttpWireInstruction {
                method: "POST".into(),
                target: "https://pds.example/xrpc/com.atproto.server.refreshSession".into(),
                headers: Vec::new(),
                body: Vec::new(),
            },
            deadline: None,
            configuration: HostConfiguration {
                request_body_limit: 1024u64.into(),
                response_body_limit: 1024u64.into(),
                cancellation: None,
                monotonic_clock: None,
            },
        });
        let exec_handle = handle.map(|value| ExecutionHandle {
            value: value.into(),
        });
        let failure = NetworkHostFailure {
            attempt: attempt.clone(),
            stage,
            configuration: input.configuration.clone(),
            cause,
        };
        let effect = EffectStatus::Unknown {
            reason: UnknownEffectReason::HostFailure,
        };
        let terminal = NetworkTerminal {
            outcome: NetworkOutcome::Failed {
                failure: failure.clone(),
            },
            effect: effect.clone(),
        };
        let first_delivery = exec_handle.clone().map(|h| DeliveredObservation {
            delivery: 0u8.into(),
            observation: AdapterObservation::FailureObservation {
                attempt: attempt.clone(),
                handle: h,
                source_sequence: None,
                failure,
                effect,
            },
        });
        let state = necoherence::network_effect::network_state_of(vec![AttemptRecord {
            input,
            chain: AttemptChain::Root,
            disposition: AttemptDisposition::Settled {
                handle: exec_handle.clone(),
                terminal: terminal.clone(),
            },
            first_delivery,
            late: Vec::new(),
        }])
        .unwrap();
        OperationExecution {
            state,
            terminal,
            ledger_record_count: 1,
            issued_command_count: 1,
            causal_identity: CausalIdentity {
                attempt,
                instruction_digest: "00".into(),
                handle: exec_handle,
            },
        }
    }

    #[test]
    fn start_validation_and_execution_start_failures_map_to_not_sent() {
        for (cause, expected) in [
            (
                HostFailure::UnsupportedUriScheme,
                NotSentCause::UnsupportedUriScheme,
            ),
            (
                HostFailure::InvalidHostConfiguration,
                NotSentCause::InvalidHostConfiguration,
            ),
            (
                HostFailure::DeadlineControlUnavailable,
                NotSentCause::DeadlineControlUnavailable,
            ),
            (
                HostFailure::ExecutionStartFailed,
                NotSentCause::ExecutionStartFailed,
            ),
        ] {
            let execution = sample_execution(None, HostStage::Start, cause);
            let mapped = classify_xrpc_execution(ExchangeOperation::RefreshSession, &execution);
            assert_eq!(
                mapped,
                RefreshExchange::NotSent(NotSentFailure {
                    operation: ExchangeOperation::RefreshSession,
                    cause: expected,
                })
            );
        }
    }

    #[test]
    fn agent_run_internal_start_and_response_headers_timeout_map_to_unknown() {
        for (stage, cause, expected) in [
            (
                HostStage::Start,
                HostFailure::NameResolutionFailed,
                UnknownCause::TransportFailed,
            ),
            (
                HostStage::Start,
                HostFailure::ConnectionFailed,
                UnknownCause::TransportFailed,
            ),
            (
                HostStage::Start,
                HostFailure::UnsupportedUriScheme,
                UnknownCause::TransportFailed,
            ),
            (
                HostStage::ResponseHeaders,
                HostFailure::Timeout {
                    stage: HostStage::ResponseHeaders,
                    cause: HostTimeoutCause::LibraryReported,
                },
                UnknownCause::TimeoutAfterSend,
            ),
            (
                HostStage::ResponseHeaders,
                HostFailure::Timeout {
                    stage: HostStage::ResponseHeaders,
                    cause: HostTimeoutCause::SocketReported,
                },
                UnknownCause::TimeoutAfterSend,
            ),
        ] {
            let execution = sample_execution(Some("rust-network-1"), stage, cause);
            let mapped = classify_xrpc_execution(ExchangeOperation::RefreshSession, &execution);
            assert_eq!(
                mapped,
                RefreshExchange::Unknown(UnknownFailure {
                    operation: ExchangeOperation::RefreshSession,
                    cause: expected,
                })
            );
        }
    }
}
