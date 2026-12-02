from __future__ import annotations

from dataclasses import dataclass
from typing import TypeAlias
from urllib.parse import urlencode

from necoherence.signature_values import (
    ValueFailure, decode_wire_json,
)

from . import adapter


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

    @property
    def origins(self) -> tuple[adapter.Origin, ...]:
        type_id = self.cause.definition_ref["name"] if isinstance(self.cause, ValueFailure) and self.cause.definition_ref is not None else self.type_id
        return adapter.origins_for(type_id) if type_id is not None else ()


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
        body = declaration.get("input")
        return references + ((body["type_id"],) if _body_present(body) else ())

    @property
    def output_schema_identity(self) -> str | None:
        body = self.declaration.get("message", self.declaration.get("output"))
        return _schema_identity(body["type_id"]) if _body_present(body) else None

    @property
    def failure_phases(self) -> tuple[str, ...]:
        declaration = self.declaration
        return tuple(stage for stage, present in (
            ("parameters", self.params_present),
            ("input", _body_present(declaration.get("input"))),
            ("output", _body_present(declaration.get("output"))),
            ("message", "message" in declaration),
            ("errors", bool(declaration["declared_errors"])),
        ) if present)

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
    return body is not None and adapter.type_descriptor(body["type_id"]).kind != "Unit"


def _schema_identity(type_id: str) -> str:
    definition, pointer = type_id.split("@", 1)
    document = definition.split("#", 1)[0]
    return document + "#" + pointer.removeprefix("/defs/")


def _condition_name(condition: object) -> str:
    tag = getattr(condition, "tag", None)
    return str(getattr(tag, "value", tag)) if tag is not None else str(condition)


def _failure(operation: OperationValue, phase: str, cause: ValueFailure,
             type_id: str, raw_body: bytes | None = None) -> WireFailure:
    return WireFailure(operation.operation_identity, phase, _condition_name(cause.condition),
                       _pointer(cause.value_path), type_id, cause, raw_body)


def _codec(operation: OperationValue, phase: str, type_id: str) -> adapter.ValueCodec | WireFailure:
    selected = adapter.codec(type_id)
    if isinstance(selected, adapter.ValueCodec):
        return selected
    return WireFailure(operation.operation_identity, phase, type(selected).__name__, type_id=type_id, cause=selected)


def operation_value(identity: str) -> OperationValue | WireFailure:
    declaration = adapter.operation(identity) or adapter.subscription(identity)
    if declaration is None:
        return WireFailure(identity, "operation", "unknown_operation")
    selected = adapter.codec(declaration["params"])
    if not isinstance(selected, adapter.ValueCodec):
        return WireFailure(identity, "parameters", type(selected).__name__, type_id=declaration["params"], cause=selected)
    value = OperationValue(declaration, selected.descriptor.kind != "Unit")
    for phase in ("input", "output", "message"):
        body = declaration.get(phase)
        if body is not None:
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
    declaration = operation.declaration.get("input")
    if declaration is None:
        if not isinstance(body, Unit):
            return WireFailure(operation.operation_identity, "input", "ExpectedUnit")
        encoding, mime, encoded, kind = None, None, b"", "empty"
    else:
        type_id, encoding = declaration["type_id"], declaration["encoding"]
        selected = _codec(operation, "input", type_id)
        if isinstance(selected, WireFailure):
            return selected
        if selected.descriptor.kind == "Unit":
            try:
                selected.encoder(None if isinstance(body, Unit) else body)
            except ValueFailure as cause:
                return _failure(operation, "input", cause, type_id)
            mime, encoded, kind = None, b"", "empty"
        else:
            mime = content_type if content_type is not None else encoding if "*" not in encoding else None
            if mime is None or "*" in encoding and "*" in mime.split(";", 1)[0]:
                return WireFailure(operation.operation_identity, "input", "content-type-required", type_id=type_id)
            if not _mime_matches(encoding, mime):
                return WireFailure(operation.operation_identity, "input", "content-type-mismatch", type_id=type_id)
            try:
                if selected.descriptor.kind == "RawBody":
                    selected.encoder(body)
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


def decode_output(operation: OperationValue, content_type: str | None, body: bytes) -> DecodedOutput | WireFailure:
    declaration = operation.declaration.get("output")
    if declaration is None:
        if body:
            return WireFailure(operation.operation_identity, "output", "unexpected_body", raw_body=body)
        return DecodedOutput(operation.operation_identity, None, UNIT, None)
    type_id, encoding = declaration["type_id"], declaration["encoding"]
    selected = _codec(operation, "output", type_id)
    if isinstance(selected, WireFailure):
        return selected
    if selected.descriptor.kind == "Unit":
        if body:
            return WireFailure(operation.operation_identity, "output", "unexpected_body", type_id=type_id, raw_body=body)
        return DecodedOutput(operation.operation_identity, None, UNIT, None)
    if selected.descriptor.kind == "RawBody":
        if content_type is None or not _mime_matches(encoding, content_type):
            return WireFailure(operation.operation_identity, "output", "content-type-mismatch", type_id=type_id, raw_body=body)
        try:
            selected.encoder(body)
            value = body
        except ValueFailure as cause:
            return _failure(operation, "output", cause, type_id, body)
    else:
        if content_type is None or not _mime_matches(encoding, content_type):
            return WireFailure(operation.operation_identity, "output", "content_type", type_id=type_id, raw_body=body)
        try:
            value = selected.decode(body.decode("utf-8"))
        except ValueFailure as cause:
            return _failure(operation, "output", cause, type_id, body)
        except (ValueError, UnicodeError) as cause:
            return WireFailure(operation.operation_identity, "output", "non_json", type_id=type_id, cause=cause, raw_body=body)
    return DecodedOutput(operation.operation_identity, _schema_identity(type_id), value, type_id)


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
    result = {"operation_identity": value.operation_identity}
    if isinstance(value, (DeclaredErrorResult, UnknownErrorResult)):
        result.update(kind="declared_error" if isinstance(value, DeclaredErrorResult) else "unknown_error",
                      error=value.error, message=value.message)
    elif isinstance(value, ErrorSchemaViolation):
        result.update(kind="schema_violation", field=value.field, condition=value.condition)
    else:
        result["kind"] = "non_json_failure"
    if not isinstance(value, DeclaredErrorResult):
        result.update(status=value.status, raw_body=value.raw_body.hex())
    return result


def normalize_output(value: DecodedOutput | WireFailure) -> dict[str, object]:
    if isinstance(value, WireFailure):
        return normalize_wire_failure(value)
    if value.type_id is None:
        body = {"kind": "empty", "hex": ""}
    elif isinstance(value.value, bytes):
        body = {"kind": "bytes", "hex": value.value.hex()}
    else:
        selected = adapter.codec(value.type_id)
        if not isinstance(selected, adapter.ValueCodec):
            return normalize_wire_failure(WireFailure(value.operation_identity, "output", type(selected).__name__, type_id=value.type_id, cause=selected))
        body = {"kind": "json", "value": decode_wire_json(selected.encode(value.value))}
    return {"operation_identity": value.operation_identity, "schema_identity": value.schema_identity, "body": body}


def normalize_wire_failure(value: WireFailure) -> dict[str, object]:
    result = {"kind": "failure", "operation_identity": value.operation_identity,
              "phase": value.phase, "condition": value.condition, "path": value.path}
    if value.raw_body is not None:
        result["raw_body"] = value.raw_body.hex()
    return result
