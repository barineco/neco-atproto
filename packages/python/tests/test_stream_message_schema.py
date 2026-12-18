from __future__ import annotations

from copy import deepcopy
from typing import get_type_hints

import pytest

from neco_atproto import (
    CidLink,
    IgnoredFrame,
    MessageSchemaFailure,
    MessageStructuralFailure,
    RawStreamFrame,
    SubscribeReposMessage,
    adapter,
    decode_frame,
    decode_message,
    normalize_drisl,
    normalize_message,
)
from necoherence.generated_runtime import GeneratedRecord, GeneratedVariant


_OPERATION = "com.atproto.sync.subscribeRepos"
_CID = CidLink(b"\x01\x71\x12\x20" + bytes(range(32)))
_TIME = "2026-10-01T00:00:00Z"
_MESSAGES = {
    "#commit": {
        "seq": 1, "rebase": False, "tooBig": False, "repo": "did:plc:example",
        "commit": _CID, "rev": "3jzfcijpj2z2a", "since": None, "blocks": b"\xff\x00",
        "ops": [{"action": "delete", "path": "app.bsky.feed.post/example", "cid": None}],
        "blobs": [_CID], "time": _TIME,
    },
    "#sync": {"seq": 2, "did": "did:plc:example", "blocks": b"\xff\x00", "rev": "opaque", "time": _TIME},
    "#identity": {"seq": 3, "did": "did:plc:example", "time": _TIME, "handle": "handle.invalid"},
    "#account": {"seq": 4, "did": "did:plc:example", "time": _TIME, "active": False, "status": "future-status"},
    "#info": {"name": "future-info", "message": "updated"},
}
_MESSAGE_TYPE_IDS = {
    variant: f"{_OPERATION}@/defs/main/message/schema/$variant/{_OPERATION}{variant}"
    for variant in _MESSAGES
}


def _head(major: int, size: int) -> bytes:
    if size < 24:
        return bytes((major << 5 | size,))
    for marker, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if size < 1 << (8 * width):
            return bytes((major << 5 | marker,)) + size.to_bytes(width, "big")
    raise ValueError("integer exceeds CBOR argument width")


def _cbor(value: object) -> bytes:
    if value is None:
        return b"\xf6"
    if type(value) is bool:
        return b"\xf5" if value else b"\xf4"
    if type(value) is int:
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, CidLink):
        return b"\xd8\x2a" + _cbor(b"\x00" + value.cid)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return _head(3, len(encoded)) + encoded
    if isinstance(value, list):
        return _head(4, len(value)) + b"".join(_cbor(item) for item in value)
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: (len(name.encode("utf-8")), name.encode("utf-8")))
        return _head(5, len(value)) + b"".join(_cbor(name) + _cbor(value[name]) for name in names)
    raise TypeError(type(value))


def _decode(variant: str, payload: dict[str, object]):
    framed = decode_frame(_cbor({"op": 1, "t": variant}) + _cbor(payload))
    assert isinstance(framed, RawStreamFrame)
    return decode_message(framed)


@pytest.mark.parametrize("variant", _MESSAGES)
def test_selected_message_definition_restores_typed_fields_and_preserves_model(variant: str) -> None:
    payload = deepcopy(_MESSAGES[variant])
    payload["future"] = {"bytes": b"\xff", "link": _CID, "null": None}
    decoded = _decode(variant, payload)
    assert isinstance(decoded, SubscribeReposMessage)
    assert decoded.variant == variant
    assert isinstance(decoded.value, GeneratedVariant)
    assert decoded.value.branch == _OPERATION + variant
    value = decoded.value.value
    assert isinstance(value, GeneratedRecord)
    assert value.type_id == _MESSAGE_TYPE_IDS[variant]
    if variant == "#info":
        assert value.name == "future-info"
    else:
        assert value.seq == payload["seq"]
    if variant in ("#commit", "#sync"):
        assert value.blocks == payload["blocks"]
    if variant == "#commit":
        assert value.repo == payload["repo"]
        assert value.commit == normalize_drisl(_CID)["$link"]
        assert value.since is None
        assert value.ops[0].cid is None
    assert normalize_message(decoded) == {"kind": "message", "variant": variant, "value": normalize_drisl(payload)}


def test_decode_message_return_annotation_is_resolvable() -> None:
    hints = get_type_hints(decode_message)
    assert "return" in hints


@pytest.mark.parametrize("variant,field,replacement,path", [
    ("#info", "name", None, "/name"),
    ("#info", "name", 1, "/name"),
    ("#identity", "did", "invalid", "/did"),
    ("#identity", "handle", "invalid", "/handle"),
    ("#identity", "time", "invalid", "/time"),
    ("#account", "active", 1, "/active"),
    ("#commit", "ops", [{"action": "create", "path": "x", "cid": "invalid"}], "/ops/0/cid"),
    ("#sync", "blocks", b"x" * 10001, "/blocks"),
    ("#commit", "ops", [{"action": "delete", "path": "x", "cid": None}] * 201, "/ops"),
])
def test_schema_failure_retains_payload_path_and_generated_cause(variant, field, replacement, path) -> None:
    payload = deepcopy(_MESSAGES[variant])
    payload[field] = replacement
    decoded = _decode(variant, payload)
    assert isinstance(decoded, MessageSchemaFailure)
    assert decoded.path == path
    assert decoded.origins[0]["source"]["path"] == "lexicons/com/atproto/sync/subscribeRepos.json"
    assert decoded.origins[0]["source"]["repository"] == "bluesky-social/atproto"
    assert decoded.origins[0]["locator"][0].startswith("/defs/")
    expected_path = tuple(path[1:].split("/"))
    assert tuple(str(getattr(part, "value", part)) for part in decoded.cause.value_path) == expected_path
    assert normalize_message(decoded) == {
        "kind": "failure", "operation": _OPERATION, "phase": "message",
        "condition": "schema_violation", "offset": None, "path": path,
    }


@pytest.mark.parametrize("variant", _MESSAGES)
def test_missing_required_message_field_is_schema_failure(variant: str) -> None:
    payload = deepcopy(_MESSAGES[variant])
    field = "name" if variant == "#info" else "seq"
    del payload[field]
    decoded = _decode(variant, payload)
    assert isinstance(decoded, MessageSchemaFailure)
    assert decoded.path == "/" + field
    assert decoded.condition == "MissingRequired"


def test_header_type_selects_schema_without_using_payload_discriminator() -> None:
    decoded = _decode("#identity", _MESSAGES["#info"])
    assert isinstance(decoded, MessageSchemaFailure)
    assert decoded.condition == "MissingRequired"
    decoded = _decode("#info", {"$type": _OPERATION + "#identity", "name": "future"})
    assert isinstance(decoded, SubscribeReposMessage)
    assert isinstance(decoded.value, GeneratedVariant)
    assert decoded.value.branch == _OPERATION + "#info"
    assert isinstance(decoded.value.value, GeneratedRecord)
    assert decoded.value.value.type_id == _MESSAGE_TYPE_IDS["#info"]
    assert decoded.value.value.name == "future"
    assert normalize_message(decoded)["value"]["$type"] == _OPERATION + "#identity"


def test_schema_checks_distinguish_exact_bounds_from_overflow() -> None:
    payload = deepcopy(_MESSAGES["#sync"])
    payload["blocks"] = b"x" * 10000
    decoded = _decode("#sync", payload)
    assert isinstance(decoded, SubscribeReposMessage)
    assert isinstance(decoded.value, GeneratedVariant)
    assert decoded.value.branch == _OPERATION + "#sync"
    assert isinstance(decoded.value.value, GeneratedRecord)
    assert decoded.value.value.type_id == _MESSAGE_TYPE_IDS["#sync"]
    assert decoded.value.value.blocks == payload["blocks"]
    payload = deepcopy(_MESSAGES["#commit"])
    payload["ops"] *= 200
    decoded = _decode("#commit", payload)
    assert isinstance(decoded, SubscribeReposMessage)
    assert isinstance(decoded.value, GeneratedVariant)
    assert decoded.value.branch == _OPERATION + "#commit"
    assert isinstance(decoded.value.value, GeneratedRecord)
    assert decoded.value.value.type_id == _MESSAGE_TYPE_IDS["#commit"]
    assert len(decoded.value.value.ops) == 200


def test_structure_failure_remains_distinct_and_unknown_type_skips_schema() -> None:
    decoded = decode_message(RawStreamFrame(1, "#info", b"\xa1"))
    assert isinstance(decoded, MessageStructuralFailure)
    assert decoded.cause.condition == "truncated_cbor"
    assert "path" not in normalize_message(decoded)
    unknown = RawStreamFrame(1, "#future", _cbor({"name": None}))
    assert decode_message(unknown) == IgnoredFrame(1, "#future")


def test_every_message_uses_subscription_message_type_id_dispatch(monkeypatch):
    from neco_atproto import adapter

    original = adapter.codec
    calls = []

    def selected(type_id):
        calls.append(type_id)
        return original(type_id)

    monkeypatch.setattr(adapter, "codec", selected)
    message_type = adapter.subscription(_OPERATION)["message"]["type_id"]
    assert set(adapter.type_descriptor(message_type).wire_tags) == {_OPERATION + variant for variant in _MESSAGES}
    for variant, payload in _MESSAGES.items():
        decoded = _decode(variant, payload)
        assert isinstance(decoded, SubscribeReposMessage)
        assert normalize_message(decoded)["value"] == normalize_drisl(payload)
    assert len(calls) == 10
    assert set(calls) == {message_type}


@pytest.mark.parametrize("bad_type", [123, None, True, ["bad"], {"a": 1}])
def test_fi2_non_string_dollar_type_fails_before_rewrite(bad_type: object) -> None:
    payload = deepcopy(_MESSAGES["#info"])
    payload["$type"] = bad_type
    decoded = _decode("#info", payload)
    assert isinstance(decoded, MessageSchemaFailure)
    assert decoded.operation == _OPERATION
    assert decoded.path == "/$type"
    assert decoded.type_id == adapter.subscription(_OPERATION)["message"]["type_id"]
    assert normalize_message(decoded) == {
        "kind": "failure",
        "operation": _OPERATION,
        "phase": "message",
        "condition": "schema_violation",
        "offset": None,
        "path": "/$type",
    }


def test_fi3_fi4_fi5_fi7_original_type_seq_bounds_and_provenance() -> None:
    with_type = _decode("#info", {"$type": "custom.tag#v1", "name": "future"})
    assert isinstance(with_type, SubscribeReposMessage)
    assert with_type.original_type == "custom.tag#v1"
    assert normalize_message(with_type) == {
        "kind": "message",
        "variant": "#info",
        "value": {"$type": "custom.tag#v1", "name": "future"},
    }

    without_type = _decode("#identity", {**_MESSAGES["#identity"], "seq": 42})
    assert isinstance(without_type, SubscribeReposMessage)
    assert without_type.original_type is None
    assert without_type.value.value.seq == 42
    normalized_without = normalize_message(without_type)
    assert "$type" not in normalized_without["value"]

    min_val = -(1 << 63)
    max_val = (1 << 63) - 1
    bounded = _decode("#info", {"name": "future", "min": min_val, "max": max_val})
    assert isinstance(bounded, SubscribeReposMessage)
    norm_bounded = normalize_message(bounded)
    assert norm_bounded["value"]["min"] == min_val
    assert norm_bounded["value"]["max"] == max_val

    missing_req = _decode("#identity", {"seq": 1, "time": _TIME})
    assert isinstance(missing_req, MessageSchemaFailure)
    assert missing_req.operation == _OPERATION
    assert missing_req.type_id == adapter.subscription(_OPERATION)["message"]["type_id"]


@pytest.mark.parametrize("cause_name", ["NonCodec", "UnknownType"])
def test_message_dispatch_failure_is_typed(cause_name, monkeypatch):
    from neco_atproto import MessageCodecFailure, adapter

    message_type = adapter.subscription(_OPERATION)["message"]["type_id"]
    cause = adapter.NonCodec(message_type, "marker") if cause_name == "NonCodec" else adapter.UnknownType(message_type)
    monkeypatch.setattr(adapter, "codec", lambda _: cause)
    decoded = _decode("#info", _MESSAGES["#info"])
    assert isinstance(decoded, MessageCodecFailure)
    assert decoded.cause is cause
    assert normalize_message(decoded)["condition"] == cause_name
