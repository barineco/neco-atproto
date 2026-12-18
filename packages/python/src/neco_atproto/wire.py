from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, TypeAlias, TypeGuard, cast
from urllib.parse import urlencode

from necoherence.signature_values import (
    JsonFailure, ValueFailure, decode_wire_json, exact_from_json,
)

from . import adapter

ResponseKind: TypeAlias = Literal["content_type", "utf8", "syntax", "schema"]


class Unit:
    pass


UNIT = Unit()


@dataclass(frozen=True, slots=True)
class WireFailure:
    operation_identity: str
    phase: str
    condition: str
    path: str = ""
    type_id: str | None = None
    cause: ValueFailure | adapter.NonCodec | adapter.UnknownType | Exception | None = None
    raw_body: bytes | None = None
    response_kind: ResponseKind | None = None

    @property
    def origins(self) -> tuple[adapter.Origin, ...]:
        type_id = self.cause.definition_ref["name"] if isinstance(self.cause, ValueFailure) and self.cause.definition_ref is not None else self.type_id
        return adapter.origins_for(type_id) if type_id is not None else ()


def _is_subscription(decl: adapter.Operation | adapter.Subscription) -> TypeGuard[adapter.Subscription]:
    return "message" in decl


def _is_operation(decl: adapter.Operation | adapter.Subscription) -> TypeGuard[adapter.Operation]:
    return "output" in decl


@dataclass(frozen=True, slots=True)
class OperationValue:
    declaration: adapter.Operation | adapter.Subscription
    params_present: bool

    @property
    def operation_identity(self) -> str:
        return self.declaration["identity"]

    @property
    def source_revision(self) -> str:
        return self.declaration["source"]["source"]["revision"]

    @property
    def effect_class(self) -> str:
        declaration = self.declaration
        if "message" in declaration:
            return "S-FRAME"
        if declaration["kind"] == "query":
            return "Q-JSON" if declaration["output"]["encoding"] == "application/json" else "Q-BINARY"
        encoding = declaration["input"]["encoding"]
        return "P-BINARY" if encoding not in (None, "application/json") else "P-JSON"

    @property
    def input_type_ids(self) -> tuple[str, ...]:
        declaration = self.declaration
        references = (declaration["params"],) if self.params_present else ()
        if _is_operation(declaration):
            body = declaration["input"]
            return references + ((body["type_id"],) if _body_present(body) else ())
        return references

    @property
    def output_schema_identity(self) -> str | None:
        declaration = self.declaration
        if _is_subscription(declaration):
            body = declaration["message"]
        elif _is_operation(declaration):
            body = declaration["output"]
        else:
            return None
        return _schema_identity(body["type_id"]) if _body_present(body) else None

    @property
    def failure_phases(self) -> tuple[str, ...]:
        declaration = self.declaration
        if _is_subscription(declaration):
            items: tuple[tuple[str, bool], ...] = (
                ("parameters", self.params_present),
                ("message", True),
                ("errors", bool(declaration["declared_errors"])),
            )
        elif _is_operation(declaration):
            items = (
                ("parameters", self.params_present),
                ("input", _body_present(declaration["input"])),
                ("output", _body_present(declaration["output"])),
                ("errors", bool(declaration["declared_errors"])),
            )
        else:
            items = ()
        return tuple(stage for stage, present in items if present)

    @property
    def auth(self) -> str:
        return self.declaration["auth_basis"]["status"]


@dataclass(frozen=True, slots=True)
class WireRequest:
    method: str
    path: str
    query: str
    body_encoding: str | None
    content_type: str | None
    body: bytes
    body_kind: str


@dataclass(frozen=True, slots=True)
class DecodedOutput:
    operation_identity: str
    schema_identity: str | None
    value: object
    type_id: str | None
    json_value: object = None


@dataclass(frozen=True, slots=True)
class ResponseShape:
    kind: ResponseKind
    operation: str
    path: str = ""
    source: object = None


@dataclass(frozen=True, slots=True)
class DeclaredErrorResult:
    operation_identity: str
    error: str
    message: str | None


@dataclass(frozen=True, slots=True)
class UnknownErrorResult:
    operation_identity: str
    error: str
    message: str | None
    status: int
    raw_body: bytes


@dataclass(frozen=True, slots=True)
class ErrorSchemaViolation:
    operation_identity: str
    field: str
    condition: str
    status: int
    raw_body: bytes
    type_id: str
    cause: ValueFailure | adapter.NonCodec | adapter.UnknownType | None
    witness: object

    @property
    def origins(self) -> tuple[adapter.Origin, ...]:
        type_id = self.cause.definition_ref["name"] if isinstance(self.cause, ValueFailure) and self.cause.definition_ref is not None else self.type_id
        return adapter.origins_for(type_id)


@dataclass(frozen=True, slots=True)
class NonJsonFailure:
    operation_identity: str
    status: int
    raw_body: bytes
    content_type: str
    cause: Exception | None


ErrorResult: TypeAlias = DeclaredErrorResult | UnknownErrorResult | ErrorSchemaViolation | NonJsonFailure


def _pointer(parts: tuple[object, ...]) -> str:
    return "".join(
        "/" + str(getattr(part, "value", part)).replace("~", "~0").replace("/", "~1")
        for part in parts
    )


def _body_present(body: adapter.Body | None) -> bool:
    if body is None:
        return False
    descriptor = adapter.type_descriptor(body["type_id"])
    return descriptor is not None and descriptor.kind != "Unit"


def _schema_identity(type_id: str) -> str:
    definition, pointer = type_id.split("@", 1)
    document = definition.split("#", 1)[0]
    return document + "#" + pointer.removeprefix("/defs/")


def _condition_name(condition: object) -> str:
    tag = getattr(condition, "tag", None)
    return str(getattr(tag, "value", tag)) if tag is not None else str(condition)


def _failure(operation: OperationValue, phase: str, cause: ValueFailure,
             type_id: str, raw_body: bytes | None = None) -> WireFailure:
    response_kind: ResponseKind | None = "schema" if phase == "output" else None
    return WireFailure(operation.operation_identity, phase, _condition_name(cause.condition),
                       _pointer(cause.value_path), type_id, cause, raw_body, response_kind)


def _codec(operation: OperationValue, phase: str, type_id: str) -> adapter.ValueCodec | WireFailure:
    selected = adapter.codec(type_id)
    if isinstance(selected, adapter.ValueCodec):
        return selected
    response_kind: ResponseKind | None = "schema" if phase == "output" else None
    return WireFailure(operation.operation_identity, phase, type(selected).__name__, type_id=type_id, cause=selected, response_kind=response_kind)


def operation_value(identity: str) -> OperationValue | WireFailure:
    declaration: adapter.Operation | adapter.Subscription | None = adapter.operation(identity) or adapter.subscription(identity)
    if declaration is None:
        return WireFailure(identity, "operation", "unknown_operation")
    selected = adapter.codec(declaration["params"])
    if not isinstance(selected, adapter.ValueCodec):
        return WireFailure(identity, "parameters", type(selected).__name__, type_id=declaration["params"], cause=selected)
    value = OperationValue(declaration, selected.descriptor.kind != "Unit")
    if _is_subscription(declaration):
        selected_msg = _codec(value, "message", declaration["message"]["type_id"])
        if isinstance(selected_msg, WireFailure):
            return selected_msg
    elif _is_operation(declaration):
        for phase, body in (("input", declaration["input"]), ("output", declaration["output"])):
            selected_body = _codec(value, phase, body["type_id"])
            if isinstance(selected_body, WireFailure):
                return selected_body
    return value


def method_path(operation: OperationValue) -> tuple[str, str]:
    return operation.declaration["method"], operation.declaration["path"]


def encode_query(operation: OperationValue, params: object = UNIT) -> str | WireFailure:
    type_id = operation.declaration["params"]
    selected = _codec(operation, "parameters", type_id)
    if isinstance(selected, WireFailure):
        return selected
    try:
        if not operation.params_present:
            selected.encoder(None if isinstance(params, Unit) else params)
            return ""
        with_defaults = selected.decode_with_defaults(selected.encode(params))
        wire = selected.encoder(with_defaults)
    except ValueFailure as cause:
        return _failure(operation, "parameters", cause, type_id)
    names = selected.descriptor.field_names
    pairs = []
    for name, value in wire.items():
        if name not in names:
            continue
        for item in value if isinstance(value, list) else (value,):
            if isinstance(item, bool):
                text = "true" if item else "false"
            elif isinstance(item, (str, int)):
                text = str(item)
            else:
                return WireFailure(operation.operation_identity, "parameters", "query_scalar", _pointer((name,)), type_id)
            pairs.append((name, text))
    return urlencode(pairs)


def encode_request(operation: OperationValue, params: object = UNIT, body: object = UNIT,
                   content_type: str | None = None) -> WireRequest | WireFailure:
    query = encode_query(operation, params)
    if isinstance(query, WireFailure):
        return query
    if not _is_operation(operation.declaration):
        if not isinstance(body, Unit):
            return WireFailure(operation.operation_identity, "input", "ExpectedUnit")
        encoding: str | None = None
        mime: str | None = None
        encoded = b""
        kind = "empty"
    else:
        op_decl = operation.declaration
        declaration = op_decl["input"]
        type_id, encoding = declaration["type_id"], declaration["encoding"]
        selected = _codec(operation, "input", type_id)
        if isinstance(selected, WireFailure):
            return selected
        if selected.descriptor.kind == "Unit":
            try:
                selected.encoder(None if isinstance(body, Unit) else body)
            except ValueFailure as cause:
                return _failure(operation, "input", cause, type_id)
            mime = None
            encoded = b""
            kind = "empty"
        else:
            if encoding is None:
                return WireFailure(operation.operation_identity, "input", "ExpectedUnit", type_id=type_id)
            mime = content_type if content_type is not None else encoding if "*" not in encoding else None
            if mime is None or "*" in encoding and "*" in mime.split(";", 1)[0]:
                return WireFailure(operation.operation_identity, "input", "content-type-required", type_id=type_id)
            if not _mime_matches(encoding, mime):
                return WireFailure(operation.operation_identity, "input", "content-type-mismatch", type_id=type_id)
            try:
                if selected.descriptor.kind == "RawBody":
                    selected.encoder(body)
                    if not isinstance(body, bytes):
                        return WireFailure(operation.operation_identity, "input", "typed_value", type_id=type_id)
                    encoded, kind = body, "bytes"
                else:
                    encoded = selected.encode(body).encode("utf-8")
                    kind = "json"
            except ValueFailure as cause:
                return _failure(operation, "input", cause, type_id)
            except (ValueError, UnicodeError) as cause:
                return WireFailure(operation.operation_identity, "input", "json_encoding", type_id=type_id, cause=cause)
            except (AttributeError, TypeError) as cause:
                return WireFailure(operation.operation_identity, "input", "typed_value", type_id=type_id, cause=cause)
    method, path = method_path(operation)
    return WireRequest(method, path, query, encoding, mime, encoded, kind)


def _mime_matches(encoding: str, content_type: str) -> bool:
    mime = content_type.split(";", 1)[0].strip().lower()
    expected, actual = encoding.lower().split("/"), mime.split("/")
    return len(expected) == len(actual) == 2 and all(actual) and all(
        pattern == "*" or pattern == value for pattern, value in zip(expected, actual)
    )


def _content_type_matches(encoding: str, content_type: str | None) -> bool:
    if content_type is None:
        return False
    parts = content_type.split(";")
    if not _mime_matches(encoding, parts[0]):
        return False
    for raw_param in parts[1:]:
        param = raw_param.strip()
        if not param or "=" not in param:
            continue
        name, raw_value = param.split("=", 1)
        if name.strip().lower() != "charset":
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if value.lower() != "utf-8":
            return False
    return True


def decode_output(operation: OperationValue, content_type: str | None, body: bytes) -> DecodedOutput | WireFailure:
    if not _is_operation(operation.declaration):
        return WireFailure(operation.operation_identity, "output", "unexpected_body", raw_body=body, response_kind="schema")
    op_decl = operation.declaration
    declaration = op_decl["output"]
    type_id, encoding = declaration["type_id"], declaration["encoding"]
    selected = _codec(operation, "output", type_id)
    if isinstance(selected, WireFailure):
        return selected
    if selected.descriptor.kind == "Unit" or encoding is None:
        if body:
            return WireFailure(operation.operation_identity, "output", "unexpected_body", type_id=type_id, raw_body=body, response_kind="schema")
        return DecodedOutput(operation.operation_identity, None, UNIT, None, None)
    if selected.descriptor.kind == "RawBody":
        if not _content_type_matches(encoding, content_type):
            return WireFailure(operation.operation_identity, "output", "content-type-mismatch", type_id=type_id, raw_body=body, response_kind="content_type")
        try:
            selected.encoder(body)
            value: object = body
            json_value: object = body
        except ValueFailure as cause:
            return _failure(operation, "output", cause, type_id, body)
    else:
        if not _content_type_matches(encoding, content_type):
            return WireFailure(operation.operation_identity, "output", "content_type", type_id=type_id, raw_body=body, response_kind="content_type")
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as cause:
            return WireFailure(operation.operation_identity, "output", "utf8", type_id=type_id, cause=cause, raw_body=body, response_kind="utf8")
        try:
            wire_json = decode_wire_json(text)
        except JsonFailure as cause:
            return WireFailure(operation.operation_identity, "output", "non_json", type_id=type_id, cause=cause, raw_body=body, response_kind="syntax")
        exact_value = exact_from_json(wire_json)
        try:
            value = cast(Any, adapter.LEXICON_RUNTIME).decode_exact(type_id, exact_value)
        except ValueFailure as cause:
            return _failure(operation, "output", cause, type_id, body)
        json_value = wire_json
    return DecodedOutput(operation.operation_identity, _schema_identity(type_id), value, type_id, json_value)


def decode_error(operation: OperationValue, status: int, content_type: str, body: bytes) -> ErrorResult:
    identity = operation.operation_identity
    try:
        wire = decode_wire_json(body.decode("utf-8"))
    except (ValueError, UnicodeError) as cause:
        return NonJsonFailure(identity, status, body, content_type, cause)
    if not isinstance(wire, dict):
        return NonJsonFailure(identity, status, body, content_type, None)
    type_id = adapter.DEFINITION_TYPE_IDS["neco.atproto.xrpc#errorBody"][0]
    selected = adapter.codec(type_id)
    if not isinstance(selected, adapter.ValueCodec):
        return ErrorSchemaViolation(identity, "", type(selected).__name__, status, body, type_id, selected, wire)
    try:
        error_body = selected.decoder(wire)
    except ValueFailure as cause:
        condition = "required" if _condition_name(cause.condition) == "MissingRequired" else "type"
        return ErrorSchemaViolation(identity, _pointer(cause.value_path), condition, status, body, type_id, cause, cause.observed)
    name = str(error_body.error)
    if any(char.isspace() for char in name):
        return ErrorSchemaViolation(identity, "/error", "no_whitespace", status, body, type_id, None, name)
    if not name.isascii():
        return ErrorSchemaViolation(identity, "/error", "ascii", status, body, type_id, None, name)
    message = None if error_body.message is None else str(error_body.message)
    if any(error["name"] == name for error in operation.declaration["declared_errors"]):
        return DeclaredErrorResult(identity, name, message)
    return UnknownErrorResult(identity, name, message, status, body)


def normalize_operation(value: OperationValue | WireFailure) -> dict[str, object]:
    if isinstance(value, WireFailure):
        return normalize_wire_failure(value)
    references = value.input_type_ids
    return {
        "operation_identity": value.operation_identity,
        "source_revision": value.source_revision,
        "effect_class": value.effect_class,
        "input_provenance": [{"identity": reference.split("@", 1)[0].split("#", 1)[0],
                              "revision": origin["source"]["revision"], "path": origin["source"]["path"],
                              "schema_pointer": origin["locator"][0]}
                             for reference in references for origin in adapter.origins_for(reference)],
        "input_schema_identity": [_schema_identity(reference) for reference in references],
        "output_schema_identity": value.output_schema_identity,
        "failure_phases": list(value.failure_phases),
        "auth": value.auth,
    }


def normalize_request(value: WireRequest | WireFailure) -> dict[str, object]:
    if isinstance(value, WireFailure):
        return normalize_wire_failure(value)
    return {"method": value.method, "path": value.path, "query": value.query,
            "body_encoding": value.body_encoding, "content_type": value.content_type,
            "body": {"kind": value.body_kind, "hex": value.body.hex()}}


def normalize_error(value: ErrorResult) -> dict[str, object]:
    result: dict[str, object] = {"operation_identity": value.operation_identity}
    if isinstance(value, (DeclaredErrorResult, UnknownErrorResult)):
        result["kind"] = "declared_error" if isinstance(value, DeclaredErrorResult) else "unknown_error"
        result["error"] = value.error
        result["message"] = value.message
    elif isinstance(value, ErrorSchemaViolation):
        result["kind"] = "schema_violation"
        result["field"] = value.field
        result["condition"] = value.condition
    else:
        result["kind"] = "non_json_failure"
    if not isinstance(value, DeclaredErrorResult):
        result["status"] = value.status
        result["raw_body"] = value.raw_body.hex()
    return result


def normalize_output(value: DecodedOutput | WireFailure) -> dict[str, object]:
    if isinstance(value, WireFailure):
        return normalize_wire_failure(value)
    if value.type_id is None:
        body: dict[str, object] = {"kind": "empty", "hex": ""}
    elif isinstance(value.value, bytes):
        body = {"kind": "bytes", "hex": value.value.hex()}
    else:
        selected = adapter.codec(value.type_id)
        if not isinstance(selected, adapter.ValueCodec):
            return normalize_wire_failure(WireFailure(value.operation_identity, "output", type(selected).__name__, type_id=value.type_id, cause=selected))
        body = {"kind": "json", "value": decode_wire_json(selected.encode(value.value))}
    return {"operation_identity": value.operation_identity, "schema_identity": value.schema_identity, "body": body}


def normalize_wire_failure(value: WireFailure) -> dict[str, object]:
    result: dict[str, object] = {
        "kind": "failure",
        "operation_identity": value.operation_identity,
        "phase": value.phase,
        "condition": value.condition,
        "path": value.path,
    }
    if value.raw_body is not None:
        result["raw_body"] = value.raw_body.hex()
    return result
