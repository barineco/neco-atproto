from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Mapping, TypeAlias

from necoherence import network_effect as ne
from necoherence.signature_values import ValueFailure

from . import adapter, goals, network_binding, wire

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

_GET_PROFILE_OUTPUT_TYPE = "app.bsky.actor.getProfile@/defs/main/output/schema"
_GET_TIMELINE_OUTPUT_TYPE = "app.bsky.feed.getTimeline@/defs/main/output/schema"
_CREATE_POST_OUTPUT_TYPE = "com.atproto.repo.createRecord@/defs/main/output/schema"
_GET_POST_THREAD_OUTPUT_TYPE = "app.bsky.feed.getPostThread@/defs/main/output/schema"

DEFAULT_BODY_LIMIT = 16 * 1024 * 1024
_DEFAULT_PROVENANCE = "neco-atproto-python-client@1"
_NO_AUTH_OPERATIONS = frozenset(
    {
        "com.atproto.server.createSession",
        "com.atproto.server.createAccount",
    }
)
_REFRESH_OPERATIONS = frozenset({"com.atproto.server.refreshSession"})


@dataclass(frozen=True, slots=True)
class Session:
    did: str
    handle: str
    access_jwt: str
    refresh_jwt: str | None = None

    def __repr__(self) -> str:
        return (
            f"Session(did={self.did!r}, handle={self.handle!r}, "
            f"access_jwt='<redacted>', refresh_jwt={'<redacted>' if self.refresh_jwt is not None else None!r})"
        )


class ClientError(Exception):
    def __init__(self, kind: str, message: str, detail: object = None) -> None:
        self.kind = kind
        self.detail = detail
        super().__init__(message)


def _default_configuration() -> ne.HostConfiguration:
    return ne.HostConfiguration(DEFAULT_BODY_LIMIT, DEFAULT_BODY_LIMIT, None, None)


def _utc_rfc3339_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_error_header(headers: tuple[ne.RawHeaderField, ...]) -> str:
    for header in headers:
        if header.name.lower() == "content-type":
            return bytes(header.value).decode("utf-8", errors="replace")
    return ""


class AtprotoClient:
    def __init__(
        self,
        endpoint: str,
        *,
        session: Session | None = None,
        executor: network_binding.OperationExecutor | None = None,
    ) -> None:
        normalized = endpoint.rstrip("/")
        if not normalized.startswith(("http://", "https://")):
            raise ClientError("invalid_endpoint", f"invalid service endpoint: {endpoint!r}", endpoint)
        self._endpoint = normalized
        self._session = session
        self._executor = executor

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def session(self) -> Session | None:
        return self._session

    def with_session(self, session: Session) -> AtprotoClient:
        return AtprotoClient(self._endpoint, session=session, executor=self._executor)

    def with_bearer(self, did: str, handle: str, access_jwt: str) -> AtprotoClient:
        return self.with_session(Session(did=did, handle=handle, access_jwt=access_jwt))

    def without_session(self) -> AtprotoClient:
        return AtprotoClient(self._endpoint, session=None, executor=self._executor)

    def _get_executor(self) -> network_binding.OperationExecutor:
        if self._executor is not None:
            return self._executor
        return network_binding.HttpNetworkExecutor(
            self._endpoint,
            _DEFAULT_PROVENANCE,
            _default_configuration(),
        )

    def _auth_for(self, operation_id: str, session_override: Session | None = None) -> network_binding.DirectAuth:
        if operation_id in _NO_AUTH_OPERATIONS:
            return network_binding.DirectAuth.none()
        active = session_override if session_override is not None else self._session
        if active is None:
            return network_binding.DirectAuth.none()
        if operation_id in _REFRESH_OPERATIONS and active.refresh_jwt is not None:
            return network_binding.DirectAuth.bearer(active.refresh_jwt)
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
            session_override=None,
        )

    def _call_with_session(
        self,
        operation_id: str,
        *,
        params: Mapping[str, Any] | None,
        body: Any,
        content_type: str | None,
        session_override: Session | None,
    ) -> Any:
        try:
            descriptor = network_binding.operation_descriptor(operation_id)
        except KeyError as error:
            raise ClientError("unknown_operation", f"unknown AT Protocol operation: {operation_id}", operation_id) from error
        auth = self._auth_for(operation_id, session_override=session_override)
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
            return result.value
        except network_binding.NetworkOperationFailure as failure:
            if failure.phase == "status" and isinstance(failure.execution.terminal.outcome, ne.Response):
                response = failure.execution.terminal.outcome.response
                op = wire.operation_value(operation_id)
                if not isinstance(op, wire.WireFailure):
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

    def http_dispatcher(self) -> goals.SiteDispatcher:
        active_session: list[Session | None] = [self._session]

        def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
            try:
                value = self._call_with_session(
                    call.operation,
                    params=call.params if isinstance(call.params, Mapping) else None,
                    body=call.body if call.body is not None else wire.UNIT,
                    content_type=None,
                    session_override=active_session[0],
                )
            except ClientError as error:
                if error.kind == "xrpc_error" and isinstance(error.detail, wire.DeclaredErrorResult):
                    body_dict: dict[str, Any] = {"error": error.detail.error}
                    if error.detail.message is not None:
                        body_dict["message"] = error.detail.message
                    return goals.SiteOutcome.error(error.detail.error, body_dict)
                raise
            if call.operation == "com.atproto.server.createSession" and isinstance(value, Mapping):
                did = value.get("did")
                handle = value.get("handle")
                access = value.get("accessJwt")
                refresh = value.get("refreshJwt")
                if isinstance(did, str) and isinstance(handle, str) and isinstance(access, str):
                    active_session[0] = Session(
                        did=did,
                        handle=handle,
                        access_jwt=access,
                        refresh_jwt=refresh if isinstance(refresh, str) else None,
                    )
            return goals.SiteOutcome.success(value)

        return dispatch

    def run_recipe(self, recipe_id: str, inputs: Mapping[str, Any]) -> goals.GoalResult:
        return goals.execute_recipe(recipe_id, inputs, self.http_dispatcher())

    def login(self, identifier: str, password: str) -> tuple[AtprotoClient, Session]:
        value = self.call(
            "com.atproto.server.createSession",
            body={"identifier": identifier, "password": password},
        )
        if not isinstance(value, Mapping):
            raise ClientError("response_shape", "createSession response must be an object", value)
        did = value.get("did")
        handle = value.get("handle")
        access = value.get("accessJwt")
        refresh = value.get("refreshJwt")
        if not isinstance(did, str) or not isinstance(handle, str) or not isinstance(access, str):
            raise ClientError("response_shape", "createSession response missing session fields", value)
        session = Session(
            did=did,
            handle=handle,
            access_jwt=access,
            refresh_jwt=refresh if isinstance(refresh, str) else None,
        )
        return self.with_session(session), session

    def _call_typed(
        self,
        operation_id: str,
        type_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = wire.UNIT,
        content_type: str | None = None,
    ) -> Any:
        raw = self.call(operation_id, params=params, body=body, content_type=content_type)
        try:
            return adapter.LEXICON_RUNTIME.decode_exact(type_id, raw)
        except (ValueFailure, TypeError, ValueError) as error:
            raise ClientError(
                "response_shape",
                f"invalid typed response for {operation_id}: {error}",
                error,
            ) from error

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
        if self._session is None:
            raise ClientError("missing_session", "authenticated session required for create_post")
        timestamp = created_at if created_at is not None else _utc_rfc3339_now()
        return self._call_typed(
            "com.atproto.repo.createRecord",
            _CREATE_POST_OUTPUT_TYPE,
            body={
                "repo": self._session.did,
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
    "AtprotoClient",
    "ClientError",
    "Session",
]
