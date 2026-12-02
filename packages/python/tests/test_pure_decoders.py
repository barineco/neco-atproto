from __future__ import annotations

import base64
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from neco_atproto import (
    CarEnvelope, CarLimits, CidLink, DecodeFailure, ErrorFrame, IgnoredFrame, MessageStructuralFailure,
    RawStreamFrame, SubscribeReposMessage, decode_car, decode_drisl, decode_frame,
    decode_message, normalize_car, normalize_drisl, normalize_failure,
    normalize_frame, normalize_message,
)


_CID = b"\x01\x71\x12\x20" + bytes(range(32))
_LINK = b"\xd8\x2a\x58\x25\x00" + _CID
_HEADER = bytes.fromhex("a261746523696e666f626f7001")
_LIMITS = CarLimits(100000, 1000, 100000)


def _car_header(link: bytes = _LINK) -> bytes:
    header = b"\xa2\x65roots\x81" + link + b"\x67version\x01"
    return bytes((len(header),)) + header


def _car(payload: bytes = b"\xff\x00", cid: bytes = _CID) -> bytes:
    section = cid + payload
    return _car_header() + bytes((len(section),)) + section


def _assert_failure(value: object, operation: str, phase: str, condition: str, offset: int | None) -> None:
    assert isinstance(value, DecodeFailure)
    assert normalize_failure(value) == {
        "kind": "failure", "operation": operation, "phase": phase,
        "condition": condition, "offset": offset,
    }


def test_car_fixture_preserves_roots_sections_and_opaque_blocks() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    fixture = (repo_root / "codegen" / "inputs" / "protocol" /
               "sources" / "ipld" / "specs" / "transport" / "car" / "fixture" / "carv1-basic")
    car_path = fixture / "carv1-basic.car"
    json_path = fixture / "carv1-basic.json"
    if not (car_path.is_file() and json_path.is_file()):
        if os.environ.get("NECO_ATPROTO_OFFLINE") == "1":
            pytest.skip("carv1-basic fixture not cached; run python3 codegen/scripts/fetch-sources.py --group car-fixture")
        fetcher = repo_root / "codegen" / "scripts" / "fetch-sources.py"
        result = subprocess.run([sys.executable, str(fetcher), "--group", "car-fixture"], capture_output=True, text=True)
        if result.returncode != 0 or not (car_path.is_file() and json_path.is_file()):
            pytest.skip(f"unable to download carv1-basic fixture: {result.stderr.strip()}")
    data = car_path.read_bytes()
    metadata = json.loads(json_path.read_text())
    decoded = decode_car(data, _LIMITS)
    assert isinstance(decoded, CarEnvelope)
    expected_roots = [root["/"] for root in metadata["header"]["roots"]]
    assert [normalize_drisl(CidLink(root))["$link"] for root in decoded.roots] == expected_roots
    for block, expected in zip(decoded.blocks, metadata["blocks"], strict=True):
        assert (block.offset, block.length) == (expected["offset"], expected["length"])
        assert normalize_drisl(CidLink(block.cid))["$link"] == expected["cid"]["/"]
        assert block.data == data[expected["blockOffset"]:expected["blockOffset"] + expected["blockLength"]]
    assert decoded.blocks[2].data == b"cccc"
    assert decoded.blocks[4].data == b"bbbb"
    assert decoded.blocks[6].data == b"aaaa"
    normalized = normalize_car(decoded)
    assert normalized["roots"] == [root.hex() for root in decoded.roots]
    assert normalized["blocks"][2]["data"] == "63636363"


def test_car_payload_is_opaque_and_limits_count_data_only() -> None:
    data = _car()
    decoded = decode_car(data, CarLimits(len(data), 1, 2))
    assert isinstance(decoded, CarEnvelope)
    assert decoded.blocks[0].data == b"\xff\x00"
    assert decoded.blocks[0].cid == _CID
    assert decoded.blocks[0].offset == len(_car_header())
    assert decoded.blocks[0].length == len(_CID) + 3
    for limits, condition in (
        (CarLimits(len(data) - 1, 1, 2), "max_bytes"),
        (CarLimits(len(data), 0, 2), "max_blocks"),
        (CarLimits(len(data), 1, 1), "max_block_bytes"),
    ):
        _assert_failure(decode_car(data, limits), "com.atproto.sync.getRepo", "limits", condition, None)


@pytest.mark.parametrize("data,phase,condition,offset", [
    (b"", "car_header_varint", "truncated_varint", 0),
    (b"\x80", "car_header_varint", "truncated_varint", 0),
    (b"\x02\xa0", "car_header", "truncated_header", 1),
    (b"\x01\xa1", "car_header", "truncated_cbor", 2),
    (_car_header() + b"\x80", "car_section_varint", "truncated_varint", len(_car_header())),
    (_car()[:-1], "car_section", "truncated_section", len(_car_header())),
    (_car_header() + b"\x80\x01" + _CID, "car_section", "truncated_section", len(_car_header())),
    (_car_header() + b"\x03\x01\x71\x12", "car_cid", "truncated_cid", len(_car_header()) + 1),
    (_car_header(b"\xd8\x2a\x41\x00"), "car_header", "truncated_cid", 9),
    (_car_header(b"\xd8\x2a\x58\x24\x00" + _CID[:-1]), "car_header", "truncated_cid", 9),
    (_car_header(b"\xd8\x2a\x58\x26\x00" + _CID + b"\x00"), "car_header", "invalid_cid", 9),
])
def test_car_truncation_and_tagged_root_bounds(data: bytes, phase: str, condition: str, offset: int) -> None:
    _assert_failure(decode_car(data, _LIMITS), "com.atproto.sync.getRepo", phase, condition, offset)


def test_car_section_availability_precedes_block_limit() -> None:
    data = _car()[:-1]
    _assert_failure(decode_car(data, CarLimits(len(data), 0, 0)),
                    "com.atproto.sync.getRepo", "car_section", "truncated_section", len(_car_header()))


@pytest.mark.parametrize("payload,condition,offset", [
    (b"\x18\x01", "non_minimal", 0),
    (b"\x58\x01x", "non_minimal", 0),
    (b"\x9f\xff", "indefinite_length", 0),
    (b"\xff", "indefinite_length", 0),
    (b"\xa1\x01\x01", "invalid_map_key", 1),
    (b"\xa2\x61b\x00\x61a\x01", "map_key_order", 4),
    (b"\xa2\x61a\x00\x61a\x01", "duplicate_map_key", 4),
    (b"\xc0\x00", "invalid_tag", 0),
    (b"\xd9\x00\x2a\x41\x00", "non_minimal", 0),
    (b"\xd8\x2a\x01", "invalid_cid", 0),
    (b"\xd8\x2a\x41x", "invalid_cid", 0),
    (b"\x61\xff", "invalid_utf8", 0),
    (b"\xf7", "invalid_simple", 0),
    (b"\xf9\x3c\x00", "invalid_float_width", 0),
    (b"\xfa\x3f\x80\x00\x00", "invalid_float_width", 0),
    (b"\xfb" + struct.pack(">d", float("inf")), "non_finite_float", 0),
    (b"\xfb" + struct.pack(">d", float("nan")), "non_finite_float", 0),
    (b"\xfb" + struct.pack(">d", -0.0), "negative_zero", 0),
    (b"\x1c", "invalid_cbor_argument", 0),
    (b"\xfc", "invalid_cbor_argument", 0),
    (b"\x18", "truncated_cbor", 0),
    (b"\x63ab", "truncated_cbor", 0),
    (b"\x81", "truncated_cbor", 1),
    (b"\xa1\x61a", "truncated_cbor", 3),
    (b"\x00\x00", "trailing_bytes", 1),
])
def test_frame_rejects_noncanonical_or_incomplete_drisl(payload: bytes, condition: str, offset: int) -> None:
    value = decode_frame(_HEADER + payload)
    _assert_failure(value, "com.atproto.sync.subscribeRepos", "frame_payload", condition, len(_HEADER) + offset)


@pytest.mark.parametrize("data,condition,offset", [
    (b"", "truncated_cbor", 0),
    (b"\xa1\x62op\x18", "truncated_cbor", 4),
    (b"\x00\xa0", "invalid_frame_header", None),
    (b"\xa0\xa0", "invalid_frame_header", None),
    (b"\xa1\x62op\xf5\xa0", "invalid_frame_header", None),
    (b"\xa1\x62op\x01\xa0", "missing_type", None),
    (b"\xa2\x61t\xf6\x62op\x01\xa0", "invalid_frame_header", None),
])
def test_frame_header_failures(data: bytes, condition: str, offset: int | None) -> None:
    _assert_failure(decode_frame(data), "com.atproto.sync.subscribeRepos", "frame_header", condition, offset)


def test_unknown_operations_and_types_preserve_dispatch_identity() -> None:
    for data, op, t in (
        (b"\xa1\x62op\x18\x63\xa0", 99, None),
        (b"\xa2\x61t\x67#future\x62op\x01\xa0", 1, "#future"),
    ):
        frame = decode_frame(data)
        assert isinstance(frame, RawStreamFrame)
        assert normalize_frame(frame) == {"kind": "frame", "op": op, "t": t, "payload": "a0"}
        assert decode_message(frame) == IgnoredFrame(op, t)
        assert normalize_message(decode_message(frame)) == {"kind": "ignored", "op": op, "t": t}
    unknown = RawStreamFrame(99, None, b"\xfb" + struct.pack(">d", 1.5))
    assert decode_message(unknown) == IgnoredFrame(99, None)


def test_error_frame_decodes_error_and_optional_message() -> None:
    data = b"\xa1\x62op\x20\xa2\x65error\x6cFutureCursor\x67message\x64late"
    frame = decode_frame(data)
    assert isinstance(frame, RawStreamFrame)
    assert decode_message(frame) == ErrorFrame("FutureCursor", "late")
    assert normalize_message(decode_message(frame)) == {"kind": "error", "error": "FutureCursor", "message": "late"}
    assert decode_message(RawStreamFrame(-1, None, b"\xa1\x65error\x60")) == ErrorFrame("", None)


@pytest.mark.parametrize("op,t,payload,condition", [
    (-1, None, b"\xa0", "invalid_error"),
    (-1, None, b"\xa1\x65error\x00", "invalid_error"),
    (-1, None, b"\xa2\x65error\x60\x67message\xf6", "invalid_error"),
    (1, "#info", b"\x80", "invalid_payload"),
    (1, "#info", b"\xa1\x61x\xfb" + struct.pack(">d", 1.5), "float_not_allowed"),
    (-1, None, b"\xa2\x61x\xfb" + struct.pack(">d", 1.5) + b"\x65error\x60", "float_not_allowed"),
    (1, "#info", b"\xa1\x61x\x1b" + (1 << 63).to_bytes(8, "big"), "integer_range"),
    (1, "#info", b"\xa1\x61x\xd8\x2a\x58\x23\x00\x12\x20" + b"x" * 32, "cid_profile"),
])
def test_message_applies_at_model_before_payload_schema(op: int, t: str | None, payload: bytes, condition: str) -> None:
    value = decode_message(RawStreamFrame(op, t, payload))
    assert isinstance(value, MessageStructuralFailure)
    _assert_failure(value.cause, "com.atproto.sync.subscribeRepos", "message", condition, None)


def test_message_normalization_preserves_bytes_links_and_null() -> None:
    payload = b"\xa4\x61a\x42\xff\x00\x61b" + _LINK + b"\x61c\xf6\x64name\x66future"
    frame = decode_frame(_HEADER + payload)
    assert isinstance(frame, RawStreamFrame)
    decoded = decode_message(frame)
    assert isinstance(decoded, SubscribeReposMessage)
    assert decoded.variant == "#info"
    assert decoded.value.value.name == "future"
    assert normalize_message(decoded) == {
        "kind": "message", "variant": "#info", "value": {
            "name": "future",
            "a": {"$bytes": "/wA"},
            "b": {"$link": "b" + base64.b32encode(_CID).decode().lower().rstrip("=")},
            "c": None,
        },
    }


def test_deeply_nested_drisl_uses_input_bounded_stack() -> None:
    data = b"\x81" * 1500 + b"\x01"
    decoded = decode_drisl(data)
    for _ in range(1500):
        assert isinstance(decoded, list)
        decoded = decoded[0]
    assert decoded == 1
