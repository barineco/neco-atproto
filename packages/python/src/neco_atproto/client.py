# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal, Mapping, TypeAlias, cast, overload

from necoherence import network_effect as ne

from . import adapter, goals, network_binding, wire
from .refresh_exchange import (
    Accepted,
    ExchangeOperation,
    InvalidResponseSchema,
    MalformedResponseBody,
    NotSent,
    NotSentCause,
    NotSentFailure,
    RefreshExchange,
    Rejected,
    ServerErrorStatus,
    UnexpectedStatus,
    _credential_from_response_token,
    _exchange_delete_session_with_execution,
    _exchange_refresh_session_with_execution,
)
from .session_state import (
    AbsentState,
    AccessSession,
    AvailableRefresh,
    CasSuccess,
    ConsumedRefresh,
    PresentState,
    RefreshState,
    SessionHolder,
    UnavailableRefresh,
)

if TYPE_CHECKING:
    from . import lexicon

    GetProfileOutput: TypeAlias = lexicon.T_app_bsky_actor_getProfile__defs_main_output_schema_eb8a4709049a
    GetTimelineOutput: TypeAlias = lexicon.T_app_bsky_feed_getTimeline__defs_main_output_schema_734d4d16fb90
    CreatePostOutput: TypeAlias = lexicon.T_com_atproto_repo_createRecord__defs_main_output_schema_04278fc5fe00
    GetPostThreadOutput: TypeAlias = lexicon.T_app_bsky_feed_getPostThread__defs_main_output_schema_44b6e84470e9
else:
    GetProfileOutput: TypeAlias = Any
    GetTimelineOutput: TypeAlias = Any
    CreatePostOutput: TypeAlias = Any
    GetPostThreadOutput: TypeAlias = Any

_GET_PROFILE_OUTPUT_TYPE: Literal["app.bsky.actor.getProfile@/defs/main/output/schema"] = (
    "app.bsky.actor.getProfile@/defs/main/output/schema"
)
_GET_TIMELINE_OUTPUT_TYPE: Literal["app.bsky.feed.getTimeline@/defs/main/output/schema"] = (
    "app.bsky.feed.getTimeline@/defs/main/output/schema"
)
_CREATE_POST_OUTPUT_TYPE: Literal["com.atproto.repo.createRecord@/defs/main/output/schema"] = (
    "com.atproto.repo.createRecord@/defs/main/output/schema"
)
_GET_POST_THREAD_OUTPUT_TYPE: Literal["app.bsky.feed.getPostThread@/defs/main/output/schema"] = (
    "app.bsky.feed.getPostThread@/defs/main/output/schema"
)

DEFAULT_BODY_LIMIT = 16 * 1024 * 1024
_DEFAULT_PROVENANCE = "neco-atproto-python-client@1"
_NO_AUTH_OPERATIONS = frozenset(
    {
        "com.atproto.server.createSession",
        "com.atproto.server.createAccount",
    }
)

CLIENT_SESSION_FAILURE_KINDS: tuple[str, ...] = (
    "missing_session",
    "missing_refresh_token",
    "refresh_consumed",
    "session_superseded",
    "refresh_via_recipe_only",
    "status",
    "schema",
    "transport",
)

ClientSessionFailureKind: TypeAlias = Literal[
    "missing_session",
    "missing_refresh_token",
    "refresh_consumed",
    "session_superseded",
    "refresh_via_recipe_only",
    "status",
    "schema",
    "transport",
]

_SESSION_FAILURE_KIND_SET = frozenset(CLIENT_SESSION_FAILURE_KINDS)


@dataclass(frozen=True, slots=True)
class Session:
    did: str
    handle: str
    access_jwt: str

    def __repr__(self) -> str:
        return (
            f"Session(did={self.did!r}, handle={self.handle!r}, "
            "access_jwt='<redacted>')"
        )


@dataclass(frozen=True, slots=True)
class RestoreSessionInput:
    did: str
    handle: str
    access_jwt: str
    refresh_token: str | None = None

    def __repr__(self) -> str:
        refresh_repr = "'<redacted>'" if self.refresh_token is not None else "None"
        return (
            f"RestoreSessionInput(did={self.did!r}, handle={self.handle!r}, "
            f"access_jwt='<redacted>', refresh_token={refresh_repr})"
        )


class ClientError(Exception):
    def __init__(self, kind: str, message: str, detail: object = None) -> None:
        self.kind = kind
        self.detail = detail
        super().__init__(message)

    def session_kind(self) -> ClientSessionFailureKind | None:
        if self.kind in _SESSION_FAILURE_KIND_SET:
            return cast(ClientSessionFailureKind, self.kind)
        if self.kind == "xrpc_error":
            return "status"
        if self.kind == "response_shape":
            return "schema"
        return None


def _default_configuration() -> ne.HostConfiguration:
    return ne.HostConfiguration(DEFAULT_BODY_LIMIT, DEFAULT_BODY_LIMIT, None, None)


def _utc_rfc3339_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_error_header(headers: tuple[ne.RawHeaderField, ...]) -> str:
    for header in headers:
        if header.name.lower() == "content-type":
            return bytes(header.value).decode("utf-8", errors="replace")
    return ""


def _non_empty_str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _session_view(access: AccessSession) -> Session:
    return Session(did=access.did, handle=access.handle, access_jwt=access.access_jwt)


def _map_unknown_cause_to_kind(cause: object) -> ClientSessionFailureKind:
    if isinstance(cause, (ServerErrorStatus, UnexpectedStatus)):
        return "status"
    if isinstance(cause, (MalformedResponseBody, InvalidResponseSchema)):
        return "schema"
    return "transport"


def _parse_create_session_payload(value: object) -> tuple[AccessSession, RefreshState]:
    if not isinstance(value, Mapping):
        raise ClientError("schema", "createSession response must be an object")
    did = _non_empty_str(value.get("did"))
    handle = _non_empty_str(value.get("handle"))
    access_jwt = _non_empty_str(value.get("accessJwt"))
    if did is None or handle is None or access_jwt is None:
        raise ClientError("schema", "createSession response missing session fields")
    cred = _credential_from_response_token(value.get("refreshJwt"))
    refresh: RefreshState = AvailableRefresh(cred) if cred is not None else UnavailableRefresh()
    return AccessSession(did=did, handle=handle, access_jwt=access_jwt), refresh


def _redact_session_output_value(value: object) -> Any:
    if not isinstance(value, Mapping) or "refreshJwt" not in value:
        return value
    out = dict(value)
    out["refreshJwt"] = "<redacted>"
    return out


class AtprotoClient:
    def __init__(
        self,
        endpoint: str,
        *,
        executor: network_binding.OperationExecutor | None = None,
    ) -> None:
        normalized = endpoint.rstrip("/")
        if not normalized.startswith(("http://", "https://")):
            raise ClientError("invalid_endpoint", f"invalid service endpoint: {endpoint!r}", endpoint)
        self._endpoint = normalized
        self._holder = SessionHolder()
        self._executor = executor

    @classmethod
    def _from_holder(
        cls,
        endpoint: str,
        holder: SessionHolder,
        executor: network_binding.OperationExecutor | None,
    ) -> AtprotoClient:
        instance = object.__new__(cls)
        instance._endpoint = endpoint
        instance._holder = holder
        instance._executor = executor
        return instance

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def session(self) -> Session | None:
        state = self._holder.snapshot()
        if isinstance(state, AbsentState):
            return None
        return _session_view(state.access)

    def restore_session(self, saved: RestoreSessionInput) -> AtprotoClient:
        did = _non_empty_str(saved.did)
        handle = _non_empty_str(saved.handle)
        access_jwt = _non_empty_str(saved.access_jwt)
        if did is None or handle is None or access_jwt is None:
            raise ClientError(
                "request_invalid",
                "restore_session requires non-empty did, handle, and access_jwt",
            )
        if saved.refresh_token is None:
            refresh: RefreshState = UnavailableRefresh()
        else:
            cred = _credential_from_response_token(saved.refresh_token)
            if cred is None:
                raise ClientError("request_invalid", "invalid refresh token in restore_session")
            refresh = AvailableRefresh(cred)
        return AtprotoClient._from_holder(
            self._endpoint,
            SessionHolder(AccessSession(did=did, handle=handle, access_jwt=access_jwt), refresh),
            self._executor,
        )

    def with_bearer(self, did: str, handle: str, access_jwt: str) -> AtprotoClient:
        return AtprotoClient._from_holder(
            self._endpoint,
            SessionHolder(
                AccessSession(did=did, handle=handle, access_jwt=access_jwt),
                UnavailableRefresh(),
            ),
            self._executor,
        )

    def without_session(self) -> AtprotoClient:
        return AtprotoClient._from_holder(
            self._endpoint,
            SessionHolder(),
            self._executor,
        )

    def refresh_session_exchange(self) -> RefreshExchange[tuple[AtprotoClient, Session]]:
        operation = ExchangeOperation.REFRESH_SESSION
        before = self._holder.snapshot()
        if isinstance(before, AbsentState) or isinstance(before.refresh, UnavailableRefresh):
            return NotSent(NotSentFailure(operation, NotSentCause.MISSING_CREDENTIAL))
        if isinstance(before.refresh, ConsumedRefresh):
            return NotSent(NotSentFailure(operation, NotSentCause.REFRESH_CONSUMED))
        credential = before.refresh.credential
        prev_access = before.access
        consume_cas = self._holder.compare_and_set(
            before.revision,
            prev_access,
            ConsumedRefresh(),
        )
        if not isinstance(consume_cas, CasSuccess):
            raise ClientError(
                "session_superseded",
                f"session superseded before {operation.value}",
                {"operation": operation.value, "completed_results": []},
            )
        consumed_revision = consume_cas.revision
        result = _exchange_refresh_session_with_execution(credential, self._get_executor())
        if isinstance(result.exchange, Accepted):
            payload = result.exchange.value
            next_access = AccessSession(
                did=payload.did,
                handle=payload.handle,
                access_jwt=payload.access_jwt,
            )
            commit_cas = self._holder.compare_and_set(
                consumed_revision,
                next_access,
                AvailableRefresh(payload.refresh_credential),
            )
            if not isinstance(commit_cas, CasSuccess):
                raise ClientError(
                    "session_superseded",
                    f"session superseded during {operation.value}",
                    {"operation": operation.value, "completed_results": []},
                )
            return Accepted((self, _session_view(next_access)))
        if isinstance(result.exchange, NotSent):
            restore_cas = self._holder.compare_and_set(
                consumed_revision,
                prev_access,
                AvailableRefresh(credential),
            )
            if not isinstance(restore_cas, CasSuccess):
                raise ClientError(
                    "session_superseded",
                    f"session superseded during {operation.value} restore",
                    {"operation": operation.value, "completed_results": []},
                )
            return result.exchange
        return result.exchange

    def delete_session_exchange(self) -> RefreshExchange[None]:
        operation = ExchangeOperation.DELETE_SESSION
        before = self._holder.snapshot()
        if isinstance(before, AbsentState) or isinstance(before.refresh, UnavailableRefresh):
            return NotSent(NotSentFailure(operation, NotSentCause.MISSING_CREDENTIAL))
        if isinstance(before.refresh, ConsumedRefresh):
            return NotSent(NotSentFailure(operation, NotSentCause.REFRESH_CONSUMED))
        credential = before.refresh.credential
        prev_access = before.access
        consume_cas = self._holder.compare_and_set(
            before.revision,
            prev_access,
            ConsumedRefresh(),
        )
        if not isinstance(consume_cas, CasSuccess):
            raise ClientError(
                "session_superseded",
                f"session superseded before {operation.value}",
                {"operation": operation.value, "completed_results": []},
            )
        consumed_revision = consume_cas.revision
        result = _exchange_delete_session_with_execution(credential, self._get_executor())
        if isinstance(result.exchange, Accepted):
            clear_cas = self._holder.compare_and_set(
                consumed_revision,
                None,
                UnavailableRefresh(),
            )
            if not isinstance(clear_cas, CasSuccess):
                raise ClientError(
                    "session_superseded",
                    f"session superseded during {operation.value}",
                    {"operation": operation.value, "completed_results": []},
                )
            return result.exchange
        if isinstance(result.exchange, NotSent):
            restore_cas = self._holder.compare_and_set(
                consumed_revision,
                prev_access,
                AvailableRefresh(credential),
            )
            if not isinstance(restore_cas, CasSuccess):
                raise ClientError(
                    "session_superseded",
                    f"session superseded during {operation.value} restore",
                    {"operation": operation.value, "completed_results": []},
                )
            return result.exchange
        return result.exchange

    def _get_executor(self) -> network_binding.OperationExecutor:
        if self._executor is not None:
            return self._executor
        return network_binding.HttpNetworkExecutor(
            self._endpoint,
            _DEFAULT_PROVENANCE,
            _default_configuration(),
        )

    def _current_access(self) -> AccessSession | None:
        state = self._holder.snapshot()
        return state.access if isinstance(state, PresentState) else None

    def _auth_for(self, operation_id: str, access_override: AccessSession | None = None) -> network_binding.DirectAuth:
        if operation_id in _NO_AUTH_OPERATIONS:
            return network_binding.DirectAuth.none()
        if operation_id in adapter.REFRESH_AUTH_OPERATIONS:
            raise ClientError(
                "refresh_via_recipe_only",
                f"refresh operation {operation_id} must be executed via recipe or exchange method",
                operation_id,
            )
        active = access_override if access_override is not None else self._current_access()
        if active is None:
            return network_binding.DirectAuth.none()
        return network_binding.DirectAuth.bearer(active.access_jwt)

    def call(
        self,
        operation_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> Any:
        return self._call_with_session(
            operation_id,
            params=params,
            body=body,
            content_type=content_type,
            access_override=None,
        )

    def _execute_operation(
        self,
        operation_id: str,
        *,
        params: Mapping[str, Any] | None,
        body: Any,
        content_type: str | None,
        access_override: AccessSession | None,
    ) -> wire.DecodedOutput:
        if operation_id in adapter.REFRESH_AUTH_OPERATIONS:
            raise ClientError(
                "refresh_via_recipe_only",
                f"refresh operation {operation_id} must be executed via recipe or exchange method",
                operation_id,
            )
        try:
            descriptor = network_binding.operation_descriptor(operation_id)
        except KeyError as error:
            raise ClientError("unknown_operation", f"unknown AT Protocol operation: {operation_id}", operation_id) from error
        op = wire.operation_value(operation_id)
        if isinstance(op, wire.WireFailure):
            raise ClientError("unknown_operation", f"unknown AT Protocol operation: {operation_id}", operation_id)
        auth = self._auth_for(operation_id, access_override=access_override)
        executor = self._get_executor()
        try:
            result = network_binding.execute_network_operation(
                descriptor,
                dict(params) if params is not None else wire.UNIT,
                auth,
                executor,
                body=body,
                content_type=content_type,
            )
        except network_binding.NetworkOperationFailure as failure:
            if failure.phase == "status" and isinstance(failure.execution.terminal.outcome, ne.Response):
                response = failure.execution.terminal.outcome.response
                decoded_err = wire.decode_error(
                    op,
                    response.status,
                    _extract_error_header(response.headers),
                    bytes(response.body),
                )
                raise ClientError("xrpc_error", f"XRPC error for {operation_id} (HTTP {response.status})", decoded_err) from failure
            raise ClientError(failure.phase, f"request failed for {operation_id}: {failure.phase}", failure.detail) from failure
        except network_binding.NetworkBindingError as error:
            raise ClientError("request_invalid", f"invalid request for {operation_id}: {error.kind}", error.detail) from error
        decoded = wire.decode_output(op, result.content_type, result.body)
        if isinstance(decoded, wire.WireFailure):
            shape_kind: wire.ResponseKind = decoded.response_kind or "schema"
            source = decoded.cause if decoded.cause is not None else decoded
            shape = wire.ResponseShape(
                kind=shape_kind,
                operation=operation_id,
                path=decoded.path,
                source=source,
            )
            if isinstance(decoded.cause, BaseException):
                raise ClientError("response_shape", f"invalid response for {operation_id}: {shape_kind}", shape) from decoded.cause
            raise ClientError("response_shape", f"invalid response for {operation_id}: {shape_kind}", shape)
        return decoded

    def _call_with_session(
        self,
        operation_id: str,
        *,
        params: Mapping[str, Any] | None,
        body: Any,
        content_type: str | None,
        access_override: AccessSession | None,
    ) -> Any:
        decoded = self._execute_operation(
            operation_id,
            params=params,
            body=body,
            content_type=content_type,
            access_override=access_override,
        )
        if decoded.value is wire.UNIT:
            return None
        return decoded.json_value

    def _execute_create_session(
        self,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> Any:
        try:
            return self._call_with_session(
                "com.atproto.server.createSession",
                params=params,
                body=body,
                content_type=content_type,
                access_override=None,
            )
        except ClientError as error:
            if error.kind == "xrpc_error":
                if isinstance(error.detail, (wire.DeclaredErrorResult, wire.UnknownErrorResult)):
                    raise
                raise ClientError(
                    "status",
                    "request failed for com.atproto.server.createSession: status",
                    error.detail,
                ) from error
            raise

    def http_dispatcher(self) -> goals.SiteDispatcher:
        initial = self._holder.snapshot()
        working_revision: int = initial.revision
        working_access: AccessSession | None = (
            initial.access if isinstance(initial, PresentState) else None
        )
        working_refresh: RefreshState = (
            initial.refresh if isinstance(initial, PresentState) else UnavailableRefresh()
        )

        def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
            nonlocal working_revision, working_access, working_refresh
            params = call.params if isinstance(call.params, Mapping) else None
            body = call.body if call.body is not None else wire.UNIT
            try:
                if call.operation == "com.atproto.server.createSession":
                    value = self._execute_create_session(params=params, body=body)
                    next_access, next_refresh = _parse_create_session_payload(value)
                    cas = self._holder.compare_and_set(working_revision, next_access, next_refresh)
                    if not isinstance(cas, CasSuccess):
                        raise ClientError(
                            "session_superseded",
                            f"session superseded during {call.operation}",
                            {"operation": call.operation, "completed_results": []},
                        )
                    working_revision = cas.revision
                    working_access = next_access
                    working_refresh = next_refresh
                    return goals.SiteOutcome.success(_redact_session_output_value(value))

                if call.operation == "com.atproto.server.refreshSession":
                    if working_access is None:
                        raise ClientError("missing_session", f"authenticated session required for {call.operation}")
                    if isinstance(working_refresh, UnavailableRefresh):
                        raise ClientError("missing_refresh_token", f"refresh token required for {call.operation}")
                    if isinstance(working_refresh, ConsumedRefresh):
                        raise ClientError("refresh_consumed", f"refresh token already consumed for {call.operation}")
                    credential = working_refresh.credential
                    prev_access = working_access
                    consume_cas = self._holder.compare_and_set(
                        working_revision,
                        prev_access,
                        ConsumedRefresh(),
                    )
                    if not isinstance(consume_cas, CasSuccess):
                        raise ClientError(
                            "session_superseded",
                            f"session superseded before {call.operation}",
                            {"operation": call.operation, "completed_results": []},
                        )
                    consumed_revision = consume_cas.revision
                    working_revision = consumed_revision
                    working_refresh = ConsumedRefresh()
                    encoded_params = dict(params) if params is not None else wire.UNIT
                    result = _exchange_refresh_session_with_execution(
                        credential,
                        self._get_executor(),
                        params=encoded_params,
                        body=body,
                    )
                    if isinstance(result.exchange, Accepted):
                        payload = result.exchange.value
                        next_access = AccessSession(
                            did=payload.did,
                            handle=payload.handle,
                            access_jwt=payload.access_jwt,
                        )
                        next_refresh = AvailableRefresh(payload.refresh_credential)
                        commit_cas = self._holder.compare_and_set(
                            consumed_revision,
                            next_access,
                            next_refresh,
                        )
                        if not isinstance(commit_cas, CasSuccess):
                            raise ClientError(
                                "session_superseded",
                                f"session superseded during {call.operation}",
                                {"operation": call.operation, "completed_results": []},
                            )
                        working_revision = commit_cas.revision
                        working_access = next_access
                        working_refresh = next_refresh
                        return goals.SiteOutcome.success(
                            {
                                "did": payload.did,
                                "handle": payload.handle,
                                "accessJwt": payload.access_jwt,
                                "refreshJwt": "<redacted>",
                            }
                        )
                    if isinstance(result.exchange, NotSent):
                        restore_cas = self._holder.compare_and_set(
                            consumed_revision,
                            prev_access,
                            AvailableRefresh(credential),
                        )
                        if not isinstance(restore_cas, CasSuccess):
                            raise ClientError(
                                "session_superseded",
                                f"session superseded during {call.operation} restore",
                                {"operation": call.operation, "completed_results": []},
                            )
                        working_revision = restore_cas.revision
                        working_refresh = AvailableRefresh(credential)
                        raise ClientError(
                            "transport",
                            f"request failed for {call.operation}: transport",
                            result.exchange.failure,
                        )
                    if isinstance(result.exchange, Rejected):
                        raise ClientError(
                            "status",
                            f"request failed for {call.operation}: HTTP {result.exchange.rejection.status}",
                            result.exchange.rejection,
                        )
                    kind = _map_unknown_cause_to_kind(result.exchange.failure.cause)
                    raise ClientError(
                        kind,
                        f"request failed for {call.operation}: {kind}",
                        result.exchange.failure,
                    )

                if call.operation == "com.atproto.server.deleteSession":
                    if working_access is None:
                        raise ClientError("missing_session", f"authenticated session required for {call.operation}")
                    if isinstance(working_refresh, UnavailableRefresh):
                        raise ClientError("missing_refresh_token", f"refresh token required for {call.operation}")
                    if isinstance(working_refresh, ConsumedRefresh):
                        raise ClientError("refresh_consumed", f"refresh token already consumed for {call.operation}")
                    credential = working_refresh.credential
                    prev_access = working_access
                    consume_cas = self._holder.compare_and_set(
                        working_revision,
                        prev_access,
                        ConsumedRefresh(),
                    )
                    if not isinstance(consume_cas, CasSuccess):
                        raise ClientError(
                            "session_superseded",
                            f"session superseded before {call.operation}",
                            {"operation": call.operation, "completed_results": []},
                        )
                    consumed_revision = consume_cas.revision
                    working_revision = consumed_revision
                    working_refresh = ConsumedRefresh()
                    encoded_params = dict(params) if params is not None else wire.UNIT
                    delete_result = _exchange_delete_session_with_execution(
                        credential,
                        self._get_executor(),
                        params=encoded_params,
                        body=body,
                    )
                    if isinstance(delete_result.exchange, Accepted):
                        clear_cas = self._holder.compare_and_set(
                            consumed_revision,
                            None,
                            UnavailableRefresh(),
                        )
                        if not isinstance(clear_cas, CasSuccess):
                            raise ClientError(
                                "session_superseded",
                                f"session superseded during {call.operation}",
                                {"operation": call.operation, "completed_results": []},
                            )
                        working_revision = clear_cas.revision
                        working_access = None
                        working_refresh = UnavailableRefresh()
                        return goals.SiteOutcome.success(None)
                    if isinstance(delete_result.exchange, NotSent):
                        restore_cas = self._holder.compare_and_set(
                            consumed_revision,
                            prev_access,
                            AvailableRefresh(credential),
                        )
                        if not isinstance(restore_cas, CasSuccess):
                            raise ClientError(
                                "session_superseded",
                                f"session superseded during {call.operation} restore",
                                {"operation": call.operation, "completed_results": []},
                            )
                        working_revision = restore_cas.revision
                        working_refresh = AvailableRefresh(credential)
                        raise ClientError(
                            "transport",
                            f"request failed for {call.operation}: transport",
                            delete_result.exchange.failure,
                        )
                    if isinstance(delete_result.exchange, Rejected):
                        raise ClientError(
                            "status",
                            f"request failed for {call.operation}: HTTP {delete_result.exchange.rejection.status}",
                            delete_result.exchange.rejection,
                        )
                    kind = _map_unknown_cause_to_kind(delete_result.exchange.failure.cause)
                    raise ClientError(
                        kind,
                        f"request failed for {call.operation}: {kind}",
                        delete_result.exchange.failure,
                    )

                value = self._call_with_session(
                    call.operation,
                    params=params,
                    body=body,
                    content_type=None,
                    access_override=working_access,
                )
                return goals.SiteOutcome.success(value)
            except ClientError as error:
                if error.kind == "xrpc_error" and isinstance(error.detail, wire.DeclaredErrorResult):
                    body_dict: dict[str, Any] = {"error": error.detail.error}
                    if error.detail.message is not None:
                        body_dict["message"] = error.detail.message
                    return goals.SiteOutcome.error(error.detail.error, body_dict)
                raise

        return dispatch

    def run_recipe(self, recipe_id: str, inputs: Mapping[str, Any]) -> goals.GoalResult:
        return goals.execute_recipe(recipe_id, inputs, self.http_dispatcher())

    def login(self, identifier: str, password: str) -> tuple[AtprotoClient, Session]:
        before = self._holder.snapshot()
        value = self._execute_create_session(
            body={"identifier": identifier, "password": password},
        )
        next_access, next_refresh = _parse_create_session_payload(value)
        cas = self._holder.compare_and_set(before.revision, next_access, next_refresh)
        if not isinstance(cas, CasSuccess):
            raise ClientError(
                "session_superseded",
                "session superseded during com.atproto.server.createSession",
                {"operation": "com.atproto.server.createSession", "completed_results": []},
            )
        return self, _session_view(next_access)

    @overload
    def _call_typed(
        self,
        operation_id: str,
        type_id: Literal["app.bsky.actor.getProfile@/defs/main/output/schema"],
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> GetProfileOutput: ...

    @overload
    def _call_typed(
        self,
        operation_id: str,
        type_id: Literal["app.bsky.feed.getTimeline@/defs/main/output/schema"],
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> GetTimelineOutput: ...

    @overload
    def _call_typed(
        self,
        operation_id: str,
        type_id: Literal["com.atproto.repo.createRecord@/defs/main/output/schema"],
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> CreatePostOutput: ...

    @overload
    def _call_typed(
        self,
        operation_id: str,
        type_id: Literal["app.bsky.feed.getPostThread@/defs/main/output/schema"],
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> GetPostThreadOutput: ...

    def _call_typed(
        self,
        operation_id: str,
        type_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> Any:
        decoded = self._execute_operation(
            operation_id,
            params=params,
            body=body,
            content_type=content_type,
            access_override=None,
        )
        if decoded.type_id != type_id:
            raise ClientError(
                "response_shape",
                f"unexpected output type for {operation_id}: expected {type_id}, got {decoded.type_id}",
                wire.ResponseShape(kind="schema", operation=operation_id),
            )
        return decoded.value

    def get_profile(self, actor: str) -> GetProfileOutput:
        return self._call_typed(
            "app.bsky.actor.getProfile",
            _GET_PROFILE_OUTPUT_TYPE,
            params={"actor": actor},
        )

    def get_timeline(self, *, limit: int | None = None, cursor: str | None = None) -> GetTimelineOutput:
        params: dict[str, Any] = {}
        if limit is not None:
            params["limit"] = limit
        if cursor is not None:
            params["cursor"] = cursor
        return self._call_typed(
            "app.bsky.feed.getTimeline",
            _GET_TIMELINE_OUTPUT_TYPE,
            params=params,
        )

    def create_post(self, text: str, *, created_at: str | None = None) -> CreatePostOutput:
        active = self.session
        if active is None:
            raise ClientError("missing_session", "authenticated session required for create_post")
        timestamp = created_at if created_at is not None else _utc_rfc3339_now()
        return self._call_typed(
            "com.atproto.repo.createRecord",
            _CREATE_POST_OUTPUT_TYPE,
            body={
                "repo": active.did,
                "collection": "app.bsky.feed.post",
                "record": {
                    "$type": "app.bsky.feed.post",
                    "text": text,
                    "createdAt": timestamp,
                },
            },
        )

    def get_post_thread(self, uri: str, *, depth: int | None = None) -> GetPostThreadOutput:
        params: dict[str, Any] = {"uri": uri}
        if depth is not None:
            params["depth"] = depth
        return self._call_typed(
            "app.bsky.feed.getPostThread",
            _GET_POST_THREAD_OUTPUT_TYPE,
            params=params,
        )


__all__ = [
    "CLIENT_SESSION_FAILURE_KINDS",
    "AtprotoClient",
    "ClientError",
    "ClientSessionFailureKind",
    "RestoreSessionInput",
    "Session",
]
