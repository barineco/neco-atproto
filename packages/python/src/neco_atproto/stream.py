from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Generic, TypeAlias, TypeVar

from . import adapter
from necoherence.signature_values import ABSENT, ValueFailure, decode_wire_json

from .drisl import CidLink, DecodeFailure, DrislValue, decode_drisl, decode_prefix, failure, normalize_drisl, normalize_failure

if TYPE_CHECKING:
    from . import lexicon

    SubscribeReposPayload: TypeAlias = lexicon.T_com_atproto_sync_subscribeRepos__defs_main_message_schema_156df23fb41a
else:
    SubscribeReposPayload: TypeAlias = Any


_OPERATION = "com.atproto.sync.subscribeRepos"
_PAYLOAD = TypeVar("_PAYLOAD")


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
    discriminator: object = ABSENT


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
    if type(value.get("op")) is not int:
        return failure(_OPERATION, "frame_header", "invalid_frame_header", None)
    op = value["op"]
    if "t" in value and not isinstance(value["t"], str):
        return failure(_OPERATION, "frame_header", "invalid_frame_header", None)
    t = value.get("t")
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
    selected = None
    if frame.op == 1:
        declaration = adapter.subscription(_OPERATION)
        selected = adapter.codec(declaration["message"]["type_id"])
        if not isinstance(selected, adapter.ValueCodec):
            return MessageCodecFailure(selected)
        if _OPERATION + (frame.t or "") not in selected.descriptor.wire_tags:
            return IgnoredFrame(frame.op, frame.t)
    invalid = _data_model(payload)
    if invalid is not None:
        return MessageStructuralFailure(invalid)
    if not isinstance(payload, dict):
        return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_payload", None))
    if frame.op == -1:
        if not isinstance(payload.get("error"), str):
            return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_error", None))
        if "message" in payload and not isinstance(payload["message"], str):
            return MessageStructuralFailure(failure(_OPERATION, "message", "invalid_error", None))
        return ErrorFrame(payload["error"], payload.get("message"))
    wire = normalize_drisl(payload)
    wire["$type"] = _OPERATION + frame.t
    try:
        typed = selected.decoder(wire)
    except ValueFailure as cause:
        value_path = cause.value_path
        if value_path and getattr(value_path[0], "value", value_path[0]) == _OPERATION + frame.t:
            value_path = value_path[1:]
        path = "".join(
            "/" + str(getattr(part, "value", part)).replace("~", "~0").replace("/", "~1")
            for part in value_path
        )
        return MessageSchemaFailure(path, cause, selected.type_id)
    return SubscribeReposMessage(frame.t, typed, payload.get("$type", ABSENT))


def normalize_frame(value: RawStreamFrame | DecodeFailure) -> dict[str, object]:
    if isinstance(value, DecodeFailure):
        return normalize_failure(value)
    return {"kind": "frame", "op": value.op, "t": value.t, "payload": value.payload.hex()}


def _strip_bytes_padding(value: object) -> object:
    if isinstance(value, dict):
        if len(value) == 1 and "$bytes" in value and isinstance(value["$bytes"], str):
            return {"$bytes": value["$bytes"].rstrip("=")}
        return {k: _strip_bytes_padding(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_bytes_padding(item) for item in value]
    return value


def normalize_message(value: SubscribeReposMessage | ErrorFrame | IgnoredFrame | MessageFailure) -> dict[str, object]:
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
    selected = adapter.codec(adapter.subscription(_OPERATION)["message"]["type_id"])
    if not isinstance(selected, adapter.ValueCodec):
        return normalize_message(MessageCodecFailure(selected))
    wire = _strip_bytes_padding(decode_wire_json(selected.encode(value.value)))
    if value.discriminator is ABSENT:
        wire.pop("$type", None)
    else:
        wire["$type"] = value.discriminator
    return {"kind": "message", "variant": value.variant, "value": wire}
