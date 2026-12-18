# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
import json
from typing import Any, Generic, TypeAlias, TypeVar

from necoherence import network_effect as ne

from . import network_binding, wire

T = TypeVar("T")


class ExchangeOperation(str, Enum):
    REFRESH_SESSION = "com.atproto.server.refreshSession"
    DELETE_SESSION = "com.atproto.server.deleteSession"


class NotSentCause(str, Enum):
    MISSING_CREDENTIAL = "MissingCredential"
    REFRESH_CONSUMED = "RefreshConsumed"
    INVALID_ENDPOINT = "InvalidEndpoint"
    INVALID_REQUEST = "InvalidRequest"
    UNSUPPORTED_URI_SCHEME = "UnsupportedUriScheme"
    INVALID_HOST_CONFIGURATION = "InvalidHostConfiguration"
    DEADLINE_CONTROL_UNAVAILABLE = "DeadlineControlUnavailable"
    EXECUTION_START_FAILED = "ExecutionStartFailed"
    NAME_RESOLUTION_FAILED = "NameResolutionFailed"
    CONNECTION_FAILED = "ConnectionFailed"
    CANCELLED_BEFORE_SEND = "CancelledBeforeSend"
    DEADLINE_BEFORE_SEND = "DeadlineBeforeSend"


@dataclass(frozen=True, slots=True)
class NotSentFailure:
    operation: ExchangeOperation
    cause: NotSentCause


@dataclass(frozen=True, slots=True)
class TransportFailed:
    pass


@dataclass(frozen=True, slots=True)
class TimeoutAfterSend:
    pass


@dataclass(frozen=True, slots=True)
class CancelledAfterSend:
    pass


@dataclass(frozen=True, slots=True)
class DeadlineAfterSend:
    pass


@dataclass(frozen=True, slots=True)
class ServerErrorStatus:
    status: int


@dataclass(frozen=True, slots=True)
class UnexpectedStatus:
    status: int


@dataclass(frozen=True, slots=True)
class ResponseBodyLimitExceeded:
    pass


@dataclass(frozen=True, slots=True)
class MalformedResponseBody:
    pass


@dataclass(frozen=True, slots=True)
class InvalidResponseSchema:
    pass


UnknownCause: TypeAlias = (
    TransportFailed
    | TimeoutAfterSend
    | CancelledAfterSend
    | DeadlineAfterSend
    | ServerErrorStatus
    | UnexpectedStatus
    | ResponseBodyLimitExceeded
    | MalformedResponseBody
    | InvalidResponseSchema
)


@dataclass(frozen=True, slots=True)
class UnknownFailure:
    operation: ExchangeOperation
    cause: UnknownCause


class OAuthErrorName(str, Enum):
    INVALID_REQUEST = "invalid_request"
    INVALID_CLIENT = "invalid_client"
    INVALID_GRANT = "invalid_grant"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
    INVALID_SCOPE = "invalid_scope"
    INVALID_TOKEN = "invalid_token"
    INVALID_DPOP_PROOF = "invalid_dpop_proof"
    USE_DPOP_NONCE = "use_dpop_nonce"
    EXPIRED_TOKEN = "ExpiredToken"
    ACCOUNT_TAKEDOWN = "AccountTakedown"
    OTHER = "other"

    @classmethod
    def from_wire(cls, name: object) -> OAuthErrorName | None:
        if not isinstance(name, str) or not name:
            return None
        for member in cls:
            if member is not cls.OTHER and member.value == name:
                return member
        return cls.OTHER


@dataclass(frozen=True, slots=True)
class Rejection:
    status: int
    error: OAuthErrorName | None = None


@dataclass(frozen=True, slots=True)
class NotSent:
    failure: NotSentFailure


@dataclass(frozen=True, slots=True)
class Rejected:
    rejection: Rejection


@dataclass(frozen=True, slots=True)
class Accepted(Generic[T]):
    value: T


@dataclass(frozen=True, slots=True)
class Unknown:
    failure: UnknownFailure


RefreshExchange: TypeAlias = NotSent | Rejected | Accepted[T] | Unknown


@dataclass(frozen=True, slots=True)
class RefreshCredential:
    _token: str

    def __repr__(self) -> str:
        return "RefreshCredential(<redacted>)"

    def __str__(self) -> str:
        return "RefreshCredential(<redacted>)"


@dataclass(frozen=True, slots=True)
class RefreshSessionPayload:
    did: str
    handle: str
    access_jwt: str
    refresh_credential: RefreshCredential


@dataclass(frozen=True, slots=True)
class _RefreshExecutionResult(Generic[T]):
    exchange: RefreshExchange[T]
    execution: network_binding.OperationExecution | None


def _credential_from_response_token(token: object) -> RefreshCredential | None:
    if not isinstance(token, str) or not token:
        return None
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in token):
        return None
    return RefreshCredential(_token=token)


def _build_refresh_auth(credential: RefreshCredential) -> network_binding.DirectAuth:
    return network_binding.DirectAuth.bearer(credential._token)


def _extract_json_error_name(body: bytes) -> OAuthErrorName | None:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    return OAuthErrorName.from_wire(parsed.get("error"))


def _has_json_content_type(response: ne.RawHttpResponse) -> bool:
    headers = [field for field in response.headers if field.name.lower() == "content-type"]
    if not headers:
        return True
    if len(headers) != 1:
        return False
    try:
        value = bytes(headers[0].value).decode("utf-8")
    except UnicodeDecodeError:
        return False
    media = value.split(";", 1)[0].strip().lower()
    return media == "application/json"


def _non_empty_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _validate_refresh_session_response(
    operation: ExchangeOperation,
    response: ne.RawHttpResponse,
) -> RefreshExchange[RefreshSessionPayload]:
    if not _has_json_content_type(response):
        return Unknown(UnknownFailure(operation, MalformedResponseBody()))
    try:
        parsed = json.loads(bytes(response.body).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return Unknown(UnknownFailure(operation, MalformedResponseBody()))
    if not isinstance(parsed, Mapping):
        return Unknown(UnknownFailure(operation, InvalidResponseSchema()))
    did = _non_empty_str(parsed.get("did"))
    handle = _non_empty_str(parsed.get("handle"))
    access_jwt = _non_empty_str(parsed.get("accessJwt"))
    credential = _credential_from_response_token(parsed.get("refreshJwt"))
    if did is None or handle is None or access_jwt is None or credential is None:
        return Unknown(UnknownFailure(operation, InvalidResponseSchema()))
    return Accepted(
        RefreshSessionPayload(
            did=did,
            handle=handle,
            access_jwt=access_jwt,
            refresh_credential=credential,
        )
    )


def _validate_delete_session_response(
    operation: ExchangeOperation,
    response: ne.RawHttpResponse,
) -> RefreshExchange[None]:
    if not bytes(response.body):
        return Accepted(None)
    return Unknown(UnknownFailure(operation, InvalidResponseSchema()))


def _classify_start_failure_cause(cause: ne.HostFailure) -> NotSentCause | None:
    if isinstance(cause, ne.UnsupportedUriScheme):
        return NotSentCause.UNSUPPORTED_URI_SCHEME
    if isinstance(cause, ne.InvalidHostConfiguration):
        return NotSentCause.INVALID_HOST_CONFIGURATION
    if isinstance(cause, ne.DeadlineControlUnavailable):
        return NotSentCause.DEADLINE_CONTROL_UNAVAILABLE
    if isinstance(cause, ne.ExecutionStartFailed):
        return NotSentCause.EXECUTION_START_FAILED
    return None


def classify_network_outcome(
    operation: ExchangeOperation,
    outcome: ne.ResponseOutcome,
    started: bool,
    validate_success: Callable[[ne.RawHttpResponse], RefreshExchange[T]],
) -> RefreshExchange[T]:
    if isinstance(outcome, ne.Response):
        status = outcome.response.status
        if not isinstance(status, int) or status < 100 or status > 999:
            return Unknown(UnknownFailure(operation, MalformedResponseBody()))
        if 200 <= status < 300:
            return validate_success(outcome.response)
        if 400 <= status < 500:
            return Rejected(Rejection(status, _extract_json_error_name(bytes(outcome.response.body))))
        if 500 <= status < 600:
            return Unknown(UnknownFailure(operation, ServerErrorStatus(status)))
        return Unknown(UnknownFailure(operation, UnexpectedStatus(status)))
    if isinstance(outcome, ne.Failed):
        failure = outcome.failure
        if failure.stage == ne.HostStage.START:
            if not started:
                start_cause = _classify_start_failure_cause(failure.cause)
                if start_cause is not None:
                    return NotSent(NotSentFailure(operation, start_cause))
            if isinstance(failure.cause, ne.NameResolutionFailed):
                return NotSent(NotSentFailure(operation, NotSentCause.NAME_RESOLUTION_FAILED))
            if isinstance(failure.cause, (ne.ConnectionFailed, ne.Timeout)):
                return NotSent(NotSentFailure(operation, NotSentCause.CONNECTION_FAILED))
            return Unknown(UnknownFailure(operation, TransportFailed()))
        if isinstance(failure.cause, ne.Timeout):
            return Unknown(UnknownFailure(operation, TimeoutAfterSend()))
        if isinstance(failure.cause, ne.ResponseBodyLimitExceeded):
            return Unknown(UnknownFailure(operation, ResponseBodyLimitExceeded()))
        if isinstance(failure.cause, ne.MalformedResponse):
            return Unknown(UnknownFailure(operation, MalformedResponseBody()))
        return Unknown(UnknownFailure(operation, TransportFailed()))
    if isinstance(outcome, ne.Cancelled):
        if not started:
            return NotSent(NotSentFailure(operation, NotSentCause.CANCELLED_BEFORE_SEND))
        return Unknown(UnknownFailure(operation, CancelledAfterSend()))
    if not started:
        return NotSent(NotSentFailure(operation, NotSentCause.DEADLINE_BEFORE_SEND))
    return Unknown(UnknownFailure(operation, DeadlineAfterSend()))


def _classify_execution(
    operation: ExchangeOperation,
    execution: network_binding.OperationExecution,
    validate_success: Callable[[ne.RawHttpResponse], RefreshExchange[T]],
) -> RefreshExchange[T]:
    started = execution.causal_identity.handle is not None
    return classify_network_outcome(operation, execution.terminal.outcome, started, validate_success)


def _classify_binding_error(
    operation: ExchangeOperation,
    error: network_binding.NetworkBindingError,
) -> RefreshExchange[Any]:
    if error.kind == "InvalidAbsoluteTarget":
        return NotSent(NotSentFailure(operation, NotSentCause.INVALID_ENDPOINT))
    if error.kind in ("InvalidRequest", "UnknownOperation"):
        return NotSent(NotSentFailure(operation, NotSentCause.INVALID_REQUEST))
    if error.kind == "ReducerRejected":
        if isinstance(error.detail, ne.InvalidWireInstruction):
            return NotSent(NotSentFailure(operation, NotSentCause.INVALID_REQUEST))
        return NotSent(NotSentFailure(operation, NotSentCause.EXECUTION_START_FAILED))
    return Unknown(UnknownFailure(operation, TransportFailed()))


def _execute_refresh_operation(
    operation: ExchangeOperation,
    credential: RefreshCredential | None,
    executor: network_binding.OperationExecutor,
    validate_success: Callable[[ne.RawHttpResponse], RefreshExchange[T]],
    *,
    params: Any = wire.UNIT,
    body: Any = wire.UNIT,
    content_type: str | None = None,
) -> _RefreshExecutionResult[T]:
    if credential is None:
        return _RefreshExecutionResult(
            NotSent(NotSentFailure(operation, NotSentCause.MISSING_CREDENTIAL)),
            None,
        )
    try:
        descriptor = network_binding.operation_descriptor(operation.value)
    except KeyError:
        return _RefreshExecutionResult(
            NotSent(NotSentFailure(operation, NotSentCause.INVALID_REQUEST)),
            None,
        )
    auth = _build_refresh_auth(credential)
    try:
        result = network_binding.execute_network_operation(
            descriptor,
            params,
            auth,
            executor,
            body=body,
            content_type=content_type,
        )
        return _RefreshExecutionResult(
            _classify_execution(operation, result.execution, validate_success),
            result.execution,
        )
    except network_binding.NetworkOperationFailure as failure:
        return _RefreshExecutionResult(
            _classify_execution(operation, failure.execution, validate_success),
            failure.execution,
        )
    except network_binding.NetworkBindingError as error:
        return _RefreshExecutionResult(
            _classify_binding_error(operation, error),
            None,
        )


def _exchange_refresh_session_with_execution(
    credential: RefreshCredential | None,
    executor: network_binding.OperationExecutor,
    *,
    params: Any = wire.UNIT,
    body: Any = wire.UNIT,
    content_type: str | None = None,
) -> _RefreshExecutionResult[RefreshSessionPayload]:
    op = ExchangeOperation.REFRESH_SESSION
    return _execute_refresh_operation(
        op,
        credential,
        executor,
        lambda response: _validate_refresh_session_response(op, response),
        params=params,
        body=body,
        content_type=content_type,
    )


def _exchange_delete_session_with_execution(
    credential: RefreshCredential | None,
    executor: network_binding.OperationExecutor,
    *,
    params: Any = wire.UNIT,
    body: Any = wire.UNIT,
    content_type: str | None = None,
) -> _RefreshExecutionResult[None]:
    op = ExchangeOperation.DELETE_SESSION
    return _execute_refresh_operation(
        op,
        credential,
        executor,
        lambda response: _validate_delete_session_response(op, response),
        params=params,
        body=body,
        content_type=content_type,
    )


def exchange_refresh_session(
    credential: RefreshCredential | None,
    executor: network_binding.OperationExecutor,
) -> RefreshExchange[RefreshSessionPayload]:
    return _exchange_refresh_session_with_execution(credential, executor).exchange


def exchange_delete_session(
    credential: RefreshCredential | None,
    executor: network_binding.OperationExecutor,
) -> RefreshExchange[None]:
    return _exchange_delete_session_with_execution(credential, executor).exchange


__all__ = [
    "Accepted",
    "CancelledAfterSend",
    "DeadlineAfterSend",
    "ExchangeOperation",
    "InvalidResponseSchema",
    "MalformedResponseBody",
    "NotSent",
    "NotSentCause",
    "NotSentFailure",
    "OAuthErrorName",
    "RefreshCredential",
    "RefreshExchange",
    "RefreshSessionPayload",
    "Rejected",
    "Rejection",
    "ResponseBodyLimitExceeded",
    "ServerErrorStatus",
    "TimeoutAfterSend",
    "TransportFailed",
    "UnexpectedStatus",
    "Unknown",
    "UnknownCause",
    "UnknownFailure",
    "classify_network_outcome",
    "exchange_delete_session",
    "exchange_refresh_session",
]
