from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import time
from typing import Any, Protocol

from necoherence import network_effect as ne
from necoherence_http_adapter import HttpHostAdapter
from necoherence.request_progression import RequestIdentity

from . import adapter, wire


@dataclass(frozen=True, slots=True)
class CausalIdentity:
    attempt: ne.AttemptIdentity
    instruction_digest: str
    handle: object | None


@dataclass(frozen=True, slots=True)
class OperationExecution:
    state: ne.NetworkState
    terminal: ne.NetworkTerminal
    ledger_record_count: int
    issued_command_count: int
    causal_identity: CausalIdentity


class NetworkBindingError(Exception):
    def __init__(self, kind: str, detail: object) -> None:
        self.kind = kind
        self.detail = detail
        super().__init__(kind)


class OperationExecutor(Protocol):
    @property
    def endpoint(self) -> str: ...

    def execute(
        self, operation_id: str, instruction: ne.HttpWireInstruction
    ) -> OperationExecution: ...


class HttpNetworkExecutor:
    def __init__(
        self,
        endpoint: str,
        provenance: str,
        configuration: ne.HostConfiguration,
    ) -> None:
        self._endpoint = endpoint.rstrip("/")
        self._provenance = provenance
        self._configuration = configuration
        self._adapter = HttpHostAdapter()
        self._revision = 0
        self._last_execution: OperationExecution | None = None

    @property
    def endpoint(self) -> str:
        return self._endpoint

    @property
    def last_execution(self) -> OperationExecution | None:
        return self._last_execution

    def execute(
        self, operation_id: str, instruction: ne.HttpWireInstruction
    ) -> OperationExecution:
        attempt = ne.AttemptIdentity(
            RequestIdentity(operation_id, self._provenance, self._revision), 0
        )
        self._revision += 1
        input_value = ne.AttemptInput(
            attempt,
            instruction,
            None,
            self._configuration,
        )
        prepared_result = ne.prepare(ne.empty_network_state(), input_value)
        if not isinstance(prepared_result, ne.Prepared):
            raise NetworkBindingError("ReducerRejected", prepared_result.failure)
        command_result = ne.send_command(
            prepared_result.state, prepared_result.prepared
        )
        if not isinstance(command_result, ne.CommandReady):
            raise NetworkBindingError("ReducerRejected", command_result.failure)
        start = self._adapter.start(command_result.command)
        start_result = ne.observe_start(
            command_result.state,
            prepared_result.prepared,
            start,
        )
        if isinstance(start_result, ne.NetworkTerminalResult):
            return self._record(
                start_result.state,
                start_result.settled.terminal,
                attempt,
                instruction,
                start_result.settled.handle,
            )
        if not isinstance(start_result, ne.NetworkStarted):
            raise NetworkBindingError("ReducerRejected", start_result.failure)
        state = start_result.state
        started = start_result.started
        while True:
            result = ne.observe(state, self._adapter.observe(started))
            if isinstance(result, ne.NetworkPending):
                state = result.state
                time.sleep(0.001)
                continue
            if isinstance(result, ne.NetworkTerminalResult):
                return self._record(
                    result.state,
                    result.settled.terminal,
                    attempt,
                    instruction,
                    result.settled.handle,
                )
            if isinstance(result, ne.NetworkRejected):
                raise NetworkBindingError("ReducerRejected", result.failure)
            raise NetworkBindingError("UnexpectedNetworkStep", result)

    def _record(
        self,
        state: ne.NetworkState,
        terminal: ne.NetworkTerminal,
        attempt: ne.AttemptIdentity,
        instruction: ne.HttpWireInstruction,
        handle: object | None,
    ) -> OperationExecution:
        execution = OperationExecution(
            state,
            terminal,
            len(ne.network_attempts(state)),
            1,
            CausalIdentity(attempt, instruction_digest(instruction), handle),
        )
        self._last_execution = execution
        return execution


def absolute_target(endpoint: str, path: str) -> str:
    if path.startswith(("http://", "https://")):
        return path
    if path.startswith("/") and endpoint.startswith(("http://", "https://")):
        return endpoint.rstrip("/") + path
    raise NetworkBindingError("InvalidAbsoluteTarget", (endpoint, path))


def instruction_digest(instruction: ne.HttpWireInstruction) -> str:
    value = bytearray()
    _append(value, instruction.method.encode())
    _append(value, instruction.target.encode())
    for header in instruction.headers:
        _append(value, header.name.encode())
        _append(value, bytes(header.value))
    _append(value, bytes(instruction.body))
    return hashlib.sha256(value).hexdigest()


def _append(target: bytearray, value: bytes) -> None:
    target.extend(len(value).to_bytes(8, "big"))
    target.extend(value)


RETRY_RULE_SET = "atproto-operation-retry-rules@1"


@dataclass(frozen=True, slots=True)
class DirectAuth:
    mode: str
    token: str | None = None

    def __repr__(self) -> str:
        token_repr = "'<redacted>'" if self.token is not None else "None"
        return f"DirectAuth(mode={self.mode!r}, token={token_repr})"

    @staticmethod
    def none() -> DirectAuth:
        return DirectAuth("none")

    @staticmethod
    def bearer(token: str) -> DirectAuth:
        return DirectAuth("bearer", token)

    def headers(self) -> tuple[ne.RawHeaderField, ...]:
        if self.mode == "bearer" and self.token is not None:
            return (ne.RawHeaderField("Authorization", f"Bearer {self.token}".encode("utf-8")),)
        return ()


@dataclass(frozen=True, slots=True)
class BinaryOutput:
    media_type: str
    body: bytes


@dataclass(frozen=True, slots=True)
class NetworkOperationResult:
    value: Any
    execution: OperationExecution


class NetworkOperationFailure(Exception):
    def __init__(self, phase: str, execution: OperationExecution, detail: object) -> None:
        self.phase = phase
        self.execution = execution
        self.detail = detail
        super().__init__(phase)


@dataclass(frozen=True, slots=True)
class RetryRule:
    operation_id: str
    instruction_digest: str
    auth: dict[str, Any]


@dataclass(frozen=True, slots=True)
class RetryRuleSet:
    version: str
    rules: tuple[RetryRule, ...]


PRODUCTION_RETRY_RULES = RetryRuleSet(RETRY_RULE_SET, ())


def operation_descriptor(identity: str) -> dict[str, Any]:
    declaration = adapter.operation(identity)
    if declaration is None:
        raise KeyError(f"unknown operation: {identity}")
    return {
        "descriptor_id": declaration["identity"],
        "kind": declaration["kind"],
        "method": declaration["method"],
        "path": declaration["path"],
        "auth": {"mode": declaration["auth_basis"]["status"], "name": None},
        "output": declaration.get("output"),
    }


def _same_auth(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return left.get("mode") == right.get("mode") and left.get("name") == right.get("name")


def retry_permission(
    rule_set: RetryRuleSet,
    descriptor: dict[str, Any],
    logical: RequestIdentity,
    parent: ne.AttemptIdentity,
    instruction: ne.HttpWireInstruction,
) -> ne.RetryPermission:
    digest = instruction_digest(instruction)
    rule = next(
        (
            candidate
            for candidate in rule_set.rules
            if candidate.operation_id == descriptor["descriptor_id"]
            and candidate.instruction_digest == digest
            and _same_auth(candidate.auth, descriptor["auth"])
        ),
        None,
    )
    if rule is not None:
        next_attempt = ne.AttemptIdentity(logical, parent.ordinal + 1)
        authorization = ne.RetryAuthorization(
            logical,
            parent,
            next_attempt,
            ne.OpaqueEvidence(f"{rule_set.version}:{rule.operation_id}:{digest}"),
        )
        return ne.RetryAllowed(authorization)
    return ne.RetryDenied(
        logical,
        parent,
        ne.OpaqueEvidence(f"{rule_set.version}:missing-rule:{digest}"),
    )


def execute_network_operation(
    descriptor: dict[str, Any],
    params: Any,
    auth: DirectAuth,
    executor: OperationExecutor,
    *,
    body: Any = wire.UNIT,
    content_type: str | None = None,
) -> NetworkOperationResult:
    op = wire.operation_value(descriptor["descriptor_id"])
    if isinstance(op, wire.WireFailure):
        raise NetworkBindingError("UnknownOperation", op)
    if isinstance(params, dict):
        params_codec = adapter.codec(op.declaration["params"])
        if isinstance(params_codec, adapter.ValueCodec):
            params = params_codec.decoder(params)
    if isinstance(body, dict) and op.declaration.get("input") is not None:
        body_codec = adapter.codec(op.declaration["input"]["type_id"])
        if isinstance(body_codec, adapter.ValueCodec):
            body = body_codec.decoder(body)
    request = wire.encode_request(op, params, body, content_type)
    if isinstance(request, wire.WireFailure):
        raise NetworkBindingError("InvalidRequest", request)
    path = request.path + (f"?{request.query}" if request.query else "")
    headers: list[ne.RawHeaderField] = list(auth.headers())
    if request.content_type is not None:
        headers.append(ne.RawHeaderField("Content-Type", request.content_type.encode("utf-8")))
    if request.body:
        headers.append(ne.RawHeaderField("Content-Length", str(len(request.body)).encode("ascii")))
    output_decl = descriptor.get("output")
    if isinstance(output_decl, dict) and output_decl.get("encoding") is not None:
        headers.append(ne.RawHeaderField("Accept", str(output_decl["encoding"]).encode("utf-8")))
    instruction = ne.HttpWireInstruction(
        request.method,
        absolute_target(executor.endpoint, path),
        tuple(headers),
        request.body,
    )
    execution = executor.execute(descriptor["descriptor_id"], instruction)
    outcome = execution.terminal.outcome
    if not isinstance(outcome, ne.Response):
        raise NetworkOperationFailure("transport", execution, outcome)
    response = outcome.response
    response_body = bytes(response.body)
    if not (200 <= response.status < 300):
        raise NetworkOperationFailure("status", execution, response.status)
    encoding = output_decl.get("encoding") if isinstance(output_decl, dict) else None
    if encoding is not None and encoding != "application/json":
        media_type = next(
            (bytes(header.value).decode("utf-8") for header in response.headers if header.name.lower() == "content-type"),
            None,
        )
        if media_type is None or encoding not in ("*/*", media_type):
            raise NetworkOperationFailure("decode", execution, media_type)
        value: Any = BinaryOutput(media_type, response_body)
    elif not response_body and encoding is None:
        value = None
    else:
        try:
            value = json.loads(response_body)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise NetworkOperationFailure("decode", execution, error) from error
    return NetworkOperationResult(value, execution)


operationDescriptor = operation_descriptor
retryPermission = retry_permission
executeNetworkOperation = execute_network_operation


__all__ = [
    "BinaryOutput",
    "CausalIdentity",
    "DirectAuth",
    "HttpNetworkExecutor",
    "NetworkBindingError",
    "NetworkOperationFailure",
    "NetworkOperationResult",
    "OperationExecution",
    "OperationExecutor",
    "PRODUCTION_RETRY_RULES",
    "RETRY_RULE_SET",
    "RetryRule",
    "RetryRuleSet",
    "absolute_target",
    "executeNetworkOperation",
    "execute_network_operation",
    "instruction_digest",
    "operationDescriptor",
    "operation_descriptor",
    "retryPermission",
    "retry_permission",
]
