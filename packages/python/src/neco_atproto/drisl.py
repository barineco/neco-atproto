from __future__ import annotations

import base64
import math
import struct
from dataclasses import dataclass
from typing import Any, TypeAlias

from necoherence.signature_values import base64_encode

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


@dataclass(frozen=True, slots=True)
class SourceEvidence:
    repository: str
    revision: str
    path: str
    lines: tuple[int, int]


@dataclass(frozen=True, slots=True)
class DecodeFailure:
    operation: str
    phase: str
    condition: str
    offset: int | None
    source_evidence: tuple[SourceEvidence, ...]


@dataclass(frozen=True, slots=True)
class CidLink:
    cid: bytes


DrislValue: TypeAlias = None | bool | int | float | str | bytes | CidLink | list["DrislValue"] | dict[str, "DrislValue"]


_DAG = "specs/codecs/dag-cbor/spec.md"
_DRISL = "drisl.md"
_CAR = "specs/transport/car/carv1/index.md"
_STREAM = "src/app/[locale]/specs/event-stream/en.mdx"
_MODEL = "src/app/[locale]/specs/data-model/en.mdx"


_CONDITION_SOURCES = {
    "truncated_varint": (_CAR, (56, 56)),
    "truncated_header": (_CAR, (66, 66)),
    "truncated_section": (_CAR, (84, 92)),
    "truncated_cid": (_CAR, (96, 116)),
    "invalid_cid_version": (_CAR, (96, 108)),
    "invalid_cid": (_DAG, (35, 47)),
    "invalid_header": (_CAR, (66, 73)),
    "invalid_version": (_CAR, (77, 77)),
    "invalid_roots": (_CAR, (71, 78)),
    "max_bytes": ("src/app/[locale]/specs/repository/en.mdx", (161, 167)),
    "max_blocks": ("src/app/[locale]/specs/repository/en.mdx", (163, 167)),
    "max_block_bytes": ("src/app/[locale]/specs/repository/en.mdx", (163, 167)),
    "truncated_cbor": (_DRISL, (21, 22)),
    "non_minimal": (_DAG, (53, 56)),
    "indefinite_length": (_DAG, (60, 60)),
    "invalid_map_key": (_DAG, (43, 43)),
    "map_key_order": (_DAG, (57, 59)),
    "duplicate_map_key": (_DAG, (47, 47)),
    "invalid_tag": (_DRISL, (15, 16)),
    "invalid_utf8": (_MODEL, (36, 36)),
    "invalid_simple": (_DAG, (61, 63)),
    "invalid_cbor_argument": (_DAG, (21, 23)),
    "invalid_float_width": (_DRISL, (18, 18)),
    "non_finite_float": (_DAG, (65, 65)),
    "negative_zero": (_DRISL, (20, 20)),
    "trailing_bytes": (_DAG, (66, 66)),
    "integer_range": (_MODEL, (35, 46)),
    "float_not_allowed": (_MODEL, (60, 66)),
    "cid_profile": (_MODEL, (134, 145)),
    "invalid_frame_header": (_STREAM, (52, 57)),
    "missing_type": (_STREAM, (57, 57)),
    "invalid_payload": (_STREAM, (61, 68)),
    "invalid_error": (_STREAM, (61, 64)),
}


def failure(operation: str, phase: str, condition: str, offset: int | None) -> DecodeFailure:
    path, lines = _CONDITION_SOURCES[condition]
    if path.startswith("src/app/"):
        repository, revision = "bluesky-social/atproto-website", "ad5b0c7e299ac5f749f656d02f5a3e66895e6e15"
    elif path == _DRISL:
        repository, revision = "dasl.ing/dasl.ing", "74f3673af6fcee7610a23c6741523ca5a467a958"
    else:
        repository, revision = "ipld/ipld", "ed4042af4548aa925fa2831a4cf608029a6f8673"
    return DecodeFailure(operation, phase, condition, offset, (SourceEvidence(repository, revision, path, lines),))


def normalize_failure(value: DecodeFailure) -> dict[str, object]:
    return {"kind": "failure", "operation": value.operation, "phase": value.phase,
            "condition": value.condition, "offset": value.offset}


def read_varint(data: bytes, offset: int, end: int, operation: str, phase: str,
                base: int = 0) -> tuple[int, int] | DecodeFailure:
    start = offset
    value = 0
    shift = 0
    while offset < end:
        byte = data[offset]
        offset += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, offset
        shift += 7
    return failure(operation, phase, "truncated_varint", base + start)


def read_cid(data: bytes, offset: int, end: int, operation: str, phase: str,
             base: int = 0) -> tuple[bytes, int] | DecodeFailure:
    start = offset
    if offset + 2 <= end and data[offset:offset + 2] == b"\x12\x20":
        finish = offset + 34
    else:
        fields = []
        for index in range(4):
            field = read_varint(data, offset, end, operation, phase, base)
            if isinstance(field, DecodeFailure):
                return failure(operation, phase, "truncated_cid", base + start)
            value, offset = field
            if index == 0 and value != 1:
                return failure(operation, phase, "invalid_cid_version", base + start)
            fields.append(value)
        finish = offset + fields[3]
    if finish > end:
        return failure(operation, phase, "truncated_cid", base + start)
    return data[start:finish], finish


@dataclass(slots=True)
class _Container:
    major: int
    remaining: int
    start: int
    value: list[DrislValue] | dict[str, DrislValue] | None
    key: str | None = None
    previous_key: tuple[int, bytes] | None = None


def decode_prefix(data: bytes, offset: int, end: int, operation: str, phase: str,
                  base: int = 0, *, dag_cbor: bool = False) -> tuple[DrislValue, int] | DecodeFailure:
    stack: list[_Container] = []
    while True:
        start = offset
        if offset >= end:
            return failure(operation, phase, "truncated_cbor", base + offset)
        token = data[offset]
        offset += 1
        major, minor = token >> 5, token & 31
        if minor == 31:
            return failure(operation, phase, "indefinite_length", base + start)
        if minor >= 28:
            return failure(operation, phase, "invalid_cbor_argument", base + start)
        if major == 7:
            if minor in (20, 21, 22):
                value: DrislValue = {20: False, 21: True, 22: None}[minor]
            elif minor in (25, 26):
                return failure(operation, phase, "invalid_float_width", base + start)
            elif minor == 27:
                if offset + 8 > end:
                    return failure(operation, phase, "truncated_cbor", base + start)
                value = struct.unpack_from(">d", data, offset)[0]
                offset += 8
                if not math.isfinite(value):
                    return failure(operation, phase, "non_finite_float", base + start)
                if not dag_cbor and value == 0 and math.copysign(1, value) < 0:
                    return failure(operation, phase, "negative_zero", base + start)
            else:
                return failure(operation, phase, "invalid_simple", base + start)
        else:
            if minor < 24:
                argument = minor
            else:
                width = 1 << (minor - 24)
                if offset + width > end:
                    return failure(operation, phase, "truncated_cbor", base + start)
                argument = int.from_bytes(data[offset:offset + width], "big")
                offset += width
                minimum = {1: 24, 2: 256, 4: 65536, 8: 4294967296}[width]
                if argument < minimum:
                    return failure(operation, phase, "non_minimal", base + start)
            if major == 0:
                value = argument
            elif major == 1:
                value = -1 - argument
            elif major in (2, 3):
                finish = offset + argument
                if finish > end:
                    return failure(operation, phase, "truncated_cbor", base + start)
                raw = data[offset:finish]
                if major == 2:
                    value = raw
                else:
                    try:
                        value = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        return failure(operation, phase, "invalid_utf8", base + start)
                offset = finish
            elif major in (4, 5):
                value = [] if major == 4 else {}
                if argument:
                    stack.append(_Container(major, argument if major == 4 else argument * 2, start, value))
                    continue
            else:
                if argument != 42:
                    return failure(operation, phase, "invalid_tag", base + start)
                stack.append(_Container(6, 1, start, None))
                continue
        while stack:
            container = stack[-1]
            if container.major == 6:
                if not isinstance(value, bytes) or not value or value[0] != 0:
                    return failure(operation, phase, "invalid_cid", base + container.start)
                cid = read_cid(value, 1, len(value), operation, phase)
                if isinstance(cid, DecodeFailure):
                    return failure(operation, phase, cid.condition, base + container.start)
                cid_bytes, finish = cid
                if finish != len(value):
                    return failure(operation, phase, "invalid_cid", base + container.start)
                value = CidLink(cid_bytes)
            elif container.major == 4:
                container.value.append(value)
            elif container.remaining % 2 == 0:
                if not isinstance(value, str):
                    return failure(operation, phase, "invalid_map_key", base + start)
                key_bytes = value.encode("utf-8")
                key_order = len(key_bytes), key_bytes
                if value in container.value:
                    return failure(operation, phase, "duplicate_map_key", base + start)
                if container.previous_key is not None and key_order < container.previous_key:
                    return failure(operation, phase, "map_key_order", base + start)
                container.previous_key = key_order
                container.key = value
            else:
                container.value[container.key] = value
            container.remaining -= 1
            if container.remaining:
                break
            stack.pop()
            if container.major != 6:
                value = container.value
            start = container.start
        else:
            return value, offset


def decode_drisl(data: bytes, *, operation: str = "com.atproto.sync.subscribeRepos",
                 phase: str = "message", offset: int = 0) -> DrislValue | DecodeFailure:
    result = decode_prefix(data, 0, len(data), operation, phase, offset)
    if isinstance(result, DecodeFailure):
        return result
    value, consumed = result
    if consumed != len(data):
        return failure(operation, phase, "trailing_bytes", offset + consumed)
    return value


def _cid_string(cid: bytes) -> str:
    if cid[:2] != b"\x12\x20":
        return "b" + base64.b32encode(cid).decode("ascii").lower().rstrip("=")
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    integer = int.from_bytes(cid, "big")
    digits = []
    while integer:
        integer, remainder = divmod(integer, 58)
        digits.append(alphabet[remainder])
    return "".join(reversed(digits))


def normalize_drisl(value: DrislValue) -> object:
    result: list[object] = [None]
    pending: list[tuple[DrislValue, list | dict, int | str]] = [(value, result, 0)]
    while pending:
        current, target, key = pending.pop()
        if isinstance(current, bytes):
            target[key] = {"$bytes": base64_encode(_ATPROTO_BYTES_POLICY, current)}
        elif isinstance(current, CidLink):
            target[key] = {"$link": _cid_string(current.cid)}
        elif isinstance(current, list):
            normalized = [None] * len(current)
            target[key] = normalized
            pending.extend((child, normalized, index) for index, child in enumerate(current))
        elif isinstance(current, dict):
            normalized = dict.fromkeys(current)
            target[key] = normalized
            pending.extend((child, normalized, field) for field, child in current.items())
        else:
            target[key] = current
    return result[0]
