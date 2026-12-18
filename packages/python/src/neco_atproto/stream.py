from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Generic, TypeAlias, TypeVar

from . import adapter
from necoherence.signature_values import (
    BytesCodecFailure,
    FieldStep,
    NullValue,
    PresentValue,
    ValueCondition,
    ValueConditionTag,
    ValueFailure,
    base64_decode,
    base64_encode,
    exact_from_json,
)

from .drisl import CidLink, DecodeFailure, DrislValue, decode_drisl, decode_prefix, failure, normalize_drisl, normalize_failure

if TYPE_CHECKING:
    from . import lexicon

    SubscribeReposPayload: TypeAlias = lexicon.T_com_atproto_sync_subscribeRepos__defs_main_message_schema_156df23fb41a
else:
    SubscribeReposPayload: TypeAlias = Any


_OPERATION = "com.atproto.sync.subscribeRepos"
_PAYLOAD = TypeVar("_PAYLOAD")
_ATPROTO_BYTES_POLICY: dict[str, Any] = {
    "reference": {
        "identity": "atproto-data-model",
        "revision": "1",
        "content_digest": "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2",
    },
    "padding_optional": True,
    "alphabet": {"tag": "Standard"},
    "strict_pad_bits": True,
    "wrapper": "binary",
}


class _NormalizedBytesError(Exception):
    def __init__(self, path: str, cause: BytesCodecFailure) -> None:
        super().__init__(str(cause))
        self.path = path
        self.cause = cause


def _escape_pointer_part(part: object) -> str:
    return str(part).replace("~", "~0").replace("/", "~1")


@dataclass(frozen=True, slots=True)
class MessageStructuralFailure:
    cause: DecodeFailure


@dataclass(frozen=True, slots=True)
class MessageSchemaFailure:
    path: str
    cause: ValueFailure
    type_id: str
    operation: str = _OPERATION
    phase: str = "message"

    @property
    def condition(self) -> str:
        cond = self.cause.condition
        tag = getattr(cond, "tag", None)
        return str(getattr(tag, "value", tag)) if tag is not None else str(cond)

    @property
    def origins(self) -> tuple[adapter.Origin, ...]:
        type_id = self.cause.definition_ref["name"] if self.cause.definition_ref is not None else self.type_id
        return adapter.origins_for(type_id)


@dataclass(frozen=True, slots=True)
class MessageCodecFailure:
    cause: adapter.NonCodec | adapter.UnknownType
    operation: str = _OPERATION
    phase: str = "message"


MessageFailure: TypeAlias = MessageStructuralFailure | MessageSchemaFailure | MessageCodecFailure


@dataclass(frozen=True, slots=True)
class RawStreamFrame:
    op: int
    t: str | None
    payload: bytes


@dataclass(frozen=True, slots=True)
class SubscribeReposMessage(Generic[_PAYLOAD]):
    variant: str
    value: _PAYLOAD
    original_type: str | None = None


@dataclass(frozen=True, slots=True)
class ErrorFrame:
    error: str
    message: str | None


@dataclass(frozen=True, slots=True)
class IgnoredFrame:
    op: int
    t: str | None


def decode_frame(data: bytes) -> RawStreamFrame | DecodeFailure:
    header = decode_prefix(data, 0, len(data), _OPERATION, "frame_header")
    if isinstance(header, DecodeFailure):
        return header
    value, payload_start = header
    if not isinstance(value, dict):
        return failure(_OPERATION, "frame_header", "invalid_frame_header", None)
    op_raw = value.get("op")
    if type(op_raw) is not int:
        return failure(_OPERATION, "frame_header", "invalid_frame_header", None)
    op: int = op_raw
    if "t" in value and not isinstance(value["t"], str):
        return failure(_OPERATION, "frame_header", "invalid_frame_header", None)
    t_raw = value.get("t")
    t: str | None = t_raw if isinstance(t_raw, str) else None
    if op == 1 and t is None:
        return failure(_OPERATION, "frame_header", "missing_type", None)
    payload = decode_prefix(data, payload_start, len(data), _OPERATION, "frame_payload")
    if isinstance(payload, DecodeFailure):
        return payload
    _, consumed = payload
    if consumed != len(data):
        return failure(_OPERATION, "frame_payload", "trailing_bytes", consumed)
    return RawStreamFrame(op, t, data[payload_start:])


def _data_model(value: DrislValue) -> DecodeFailure | None:
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, float):
            return failure(_OPERATION, "message", "float_not_allowed", None)
        if type(current) is int and not -(1 << 63) <= current < (1 << 63):
            return failure(_OPERATION, "message", "integer_range", None)
        if isinstance(current, CidLink):
            if len(current.cid) != 36 or current.cid[:4] not in (b"\x01\x71\x12\x20", b"\x01\x55\x12\x20"):
                return failure(_OPERATION, "message", "cid_profile", None)
        elif isinstance(current, list):
            pending.extend(reversed(current))
        elif isinstance(current, dict):
            pending.extend(reversed(tuple(current.values())))
    return None


def decode_message(frame: RawStreamFrame) -> SubscribeReposMessage[SubscribeReposPayload] | ErrorFrame | IgnoredFrame | MessageFailure:
    payload = decode_drisl(frame.payload, operation=_OPERATION, phase="message")
    if isinstance(payload, DecodeFailure):
        return MessageStructuralFailure(payload)
    if frame.op not in (1, -1):
        return IgnoredFrame(frame.op, frame.t)
    selected: adapter.ValueCodec | None = None
    if frame.op == 1:
        declaration = adapter.subscription(_OPERATION)
        if declaration is None:
            return MessageCodecFailure(adapter.UnknownType(_OPERATION))
        codec_result = adapter.codec(declaration["message"]["type_id"])
        if not isinstance(codec_result, adapter.ValueCodec):
            return MessageCodecFailure(codec_result)
        selected = codec_result
        if frame.t is None or _OPERATION + frame.t not in selected.descriptor.wire_tags:
            return IgnoredFrame(frame.op, frame.t)
    invalid = _data_model(payload)
    if invalid is not None:
        return MessageStructuralFailure(invalid)
    if not isinstance(payload, dict):
        return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_payload", None))
    if frame.op == -1:
        error_val = payload.get("error")
        if not isinstance(error_val, str):
            return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_error", None))
        if "message" in payload and not isinstance(payload["message"], str):
            return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_error", None))
        message_val = payload.get("message")
        return ErrorFrame(error_val, message_val if isinstance(message_val, str) else None)
    if selected is None or frame.t is None:
        return IgnoredFrame(frame.op, frame.t)
    wire_obj = normalize_drisl(payload)
    if not isinstance(wire_obj, dict):
        return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_payload", None))
    original_type: str | None = None
    if "$type" in payload:
        raw_type = payload["$type"]
        if not isinstance(raw_type, str):
            condition = (
                ValueCondition(ValueConditionTag.NULL_NOT_ALLOWED)
                if raw_type is None
                else ValueCondition(ValueConditionTag.WRONG_VALUE_KIND, "string")
            )
            observed = NullValue() if raw_type is None else PresentValue(wire_obj["$type"])
            cause = ValueFailure(None, (FieldStep("$type"),), condition, observed)
            return MessageSchemaFailure("/$type", cause, selected.type_id)
        original_type = raw_type
    wire_obj["$type"] = _OPERATION + frame.t
    try:
        typed: SubscribeReposPayload = selected.decoder(exact_from_json(wire_obj))
    except ValueFailure as cause:
        value_path = cause.value_path
        if value_path and getattr(value_path[0], "value", value_path[0]) == _OPERATION + frame.t:
            value_path = value_path[1:]
        path = "".join(
            "/" + str(getattr(part, "value", part)).replace("~", "~0").replace("/", "~1")
            for part in value_path
        )
        return MessageSchemaFailure(path, cause, selected.type_id)
    return SubscribeReposMessage(frame.t, typed, original_type)


def normalize_frame(value: RawStreamFrame | DecodeFailure) -> dict[str, object]:
    if isinstance(value, DecodeFailure):
        return normalize_failure(value)
    return {"kind": "frame", "op": value.op, "t": value.t, "payload": value.payload.hex()}


def _normalize_bytes_wire(value: object, path: str = "") -> object:
    if isinstance(value, dict):
        if len(value) == 1 and "$bytes" in value and isinstance(value["$bytes"], str):
            try:
                decoded = base64_decode(_ATPROTO_BYTES_POLICY, value["$bytes"])
            except BytesCodecFailure as exc:
                raise _NormalizedBytesError(f"{path}/$bytes", exc) from exc
            return {"$bytes": base64_encode(_ATPROTO_BYTES_POLICY, decoded)}
        return {
            k: _normalize_bytes_wire(v, f"{path}/{_escape_pointer_part(k)}")
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _normalize_bytes_wire(item, f"{path}/{index}")
            for index, item in enumerate(value)
        ]
    return value


def normalize_message(value: SubscribeReposMessage[Any] | ErrorFrame | IgnoredFrame | MessageFailure) -> dict[str, object]:
    if isinstance(value, MessageCodecFailure):
        return {"kind": "failure", "operation": value.operation, "phase": value.phase,
                "condition": type(value.cause).__name__, "offset": None, "path": ""}
    if isinstance(value, MessageSchemaFailure):
        return {"kind": "failure", "operation": value.operation, "phase": value.phase,
                "condition": "schema_violation", "offset": None, "path": value.path}
    if isinstance(value, MessageStructuralFailure):
        return normalize_failure(value.cause)
    if isinstance(value, ErrorFrame):
        return {"kind": "error", "error": value.error, "message": value.message}
    if isinstance(value, IgnoredFrame):
        return {"kind": "ignored", "op": value.op, "t": value.t}
    declaration = adapter.subscription(_OPERATION)
    if declaration is None:
        return normalize_message(MessageCodecFailure(adapter.UnknownType(_OPERATION)))
    selected = adapter.codec(declaration["message"]["type_id"])
    if not isinstance(selected, adapter.ValueCodec):
        return normalize_message(MessageCodecFailure(selected))
    try:
        wire = _normalize_bytes_wire(selected.encoder(value.value))
    except ValueFailure as cause:
        value_path = cause.value_path
        if value_path and getattr(value_path[0], "value", value_path[0]) == _OPERATION + value.variant:
            value_path = value_path[1:]
        path = "".join("/" + _escape_pointer_part(getattr(part, "value", part)) for part in value_path)
        return {"kind": "failure", "operation": _OPERATION, "phase": "message",
                "condition": "schema_violation", "offset": None, "path": path}
    except _NormalizedBytesError as exc:
        return {"kind": "failure", "operation": _OPERATION, "phase": "message",
                "condition": exc.cause.condition.value, "offset": None, "path": exc.path}
    except BytesCodecFailure as exc:
        return {"kind": "failure", "operation": _OPERATION, "phase": "message",
                "condition": exc.condition.value, "offset": None, "path": ""}
    if not isinstance(wire, dict):
        return {"kind": "failure", "operation": _OPERATION, "phase": "message",
                "condition": "schema_violation", "offset": None, "path": ""}
    if value.original_type is None:
        wire.pop("$type", None)
    else:
        wire["$type"] = value.original_type
    return {"kind": "message", "variant": value.variant, "value": wire}
