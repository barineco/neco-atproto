# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

import base64
import json
from typing import Any
from unittest.mock import patch

import pytest
from necoherence.signature_values import (
    BytesCodecCondition,
    BytesCodecFailure,
    ValueFailure,
    base64_decode,
    base64_encode,
)

from neco_atproto import (
    CidLink,
    SubscribeReposMessage,
    adapter,
    normalize_drisl,
    normalize_message,
)
from neco_atproto.stream import _NormalizedBytesError, _normalize_bytes_wire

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


def _reference_unpadded_standard_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _deterministic_inputs() -> list[bytes]:
    lengths = list(range(65)) + [192, 193, 256]
    cases: list[bytes] = []
    for length in lengths:
        cases.append(b"\x00" * length)
        cases.append(b"\xff" * length)
        cases.append(bytes(i % 256 for i in range(length)))
    return cases


def test_deterministic_vectors_and_official_unpadded_roundtrip() -> None:
    sync_codec = adapter.codec("com.atproto.sync.subscribeRepos#sync@/defs/sync")
    assert isinstance(sync_codec, adapter.ValueCodec)
    sub = adapter.subscription("com.atproto.sync.subscribeRepos")
    assert sub is not None
    msg_codec = adapter.codec(sub["message"]["type_id"])
    assert isinstance(msg_codec, adapter.ValueCodec)

    for raw in _deterministic_inputs():
        expected = _reference_unpadded_standard_base64(raw)
        encoded = base64_encode(_ATPROTO_BYTES_POLICY, raw)
        assert encoded == expected
        assert "=" not in encoded
        assert all(ch.isalnum() or ch in "+/" for ch in encoded)

        decoded = base64_decode(_ATPROTO_BYTES_POLICY, encoded)
        assert decoded == raw
        assert base64_encode(_ATPROTO_BYTES_POLICY, decoded) == encoded

        assert normalize_drisl(raw) == {"$bytes": expected}

        wire_record = {
            "blocks": {"$bytes": expected},
            "did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
            "rev": "3jzfcijpj2z2a",
            "seq": 1,
            "time": "2026-10-05T00:00:00.000Z",
        }
        decoded_sync = sync_codec.decode(json.dumps(wire_record))
        assert json.loads(sync_codec.encode(decoded_sync)) == wire_record

        decoded_msg = msg_codec.decoder(
            {
                "$type": "com.atproto.sync.subscribeRepos#sync",
                **wire_record,
            }
        )
        assert normalize_message(SubscribeReposMessage("#sync", decoded_msg)) == {
            "kind": "message",
            "variant": "#sync",
            "value": wire_record,
        }

    len_192 = base64_encode(_ATPROTO_BYTES_POLICY, b"\xab" * 192)
    assert len(len_192) == 256
    assert base64_decode(_ATPROTO_BYTES_POLICY, len_192) == b"\xab" * 192

    len_193_unpadded = base64_encode(_ATPROTO_BYTES_POLICY, b"\xab" * 193)
    assert len(len_193_unpadded) == 258
    len_193_padded = f"{len_193_unpadded}=="
    assert len(len_193_padded) == 260
    assert base64_decode(_ATPROTO_BYTES_POLICY, len_193_unpadded) == b"\xab" * 193
    assert base64_decode(_ATPROTO_BYTES_POLICY, len_193_padded) == b"\xab" * 193

    len_256 = base64_encode(_ATPROTO_BYTES_POLICY, b"\xcd" * 256)
    assert len(len_256) == 342
    assert base64_decode(_ATPROTO_BYTES_POLICY, len_256) == b"\xcd" * 256


def test_rfc4648_vectors_and_optional_padding_acceptance() -> None:
    vectors = [
        (b"", ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ]
    for raw, padded in vectors:
        assert base64_decode(_ATPROTO_BYTES_POLICY, padded) == raw
        unpadded = base64_encode(_ATPROTO_BYTES_POLICY, raw)
        assert unpadded == padded.rstrip("=")
        assert base64_decode(_ATPROTO_BYTES_POLICY, unpadded) == raw

    for accepted in ("AQ", "AQ=="):
        assert base64_decode(_ATPROTO_BYTES_POLICY, accepted) == b"\x01"


@pytest.mark.parametrize(
    "text,expected_condition,expected_fields",
    [
        ("-_8=", BytesCodecCondition.INVALID_CHARACTER, {"offset": 0, "byte": ord("-")}),
        ("AQ=", BytesCodecCondition.PADDING_COUNT, {"expected": 2, "found": 1}),
        ("AQ===", BytesCodecCondition.PADDING_COUNT, {"expected": 2, "found": 3}),
        ("AQ=ID", BytesCodecCondition.PADDING_POSITION, {"offset": 2}),
        ("A", BytesCodecCondition.INVALID_LENGTH, {}),
        ("AQIDB", BytesCodecCondition.INVALID_LENGTH, {}),
        ("=", BytesCodecCondition.PADDING_COUNT, {"expected": 0, "found": 1}),
        ("==", BytesCodecCondition.PADDING_COUNT, {"expected": 0, "found": 2}),
        ("AR", BytesCodecCondition.NON_ZERO_PADDING_BITS, {"offset": 1}),
        ("AR==", BytesCodecCondition.NON_ZERO_PADDING_BITS, {"offset": 1}),
    ],
)
def test_rejects_all_five_invalid_bytes_codec_conditions(
    text: str,
    expected_condition: BytesCodecCondition,
    expected_fields: dict[str, int],
) -> None:
    with pytest.raises(BytesCodecFailure) as exc_info:
        base64_decode(_ATPROTO_BYTES_POLICY, text)
    exc = exc_info.value
    assert exc.condition is expected_condition
    for attr, value in expected_fields.items():
        assert getattr(exc, attr) == value


def test_enforces_strict_pad_bits_and_normalization_across_python_entries() -> None:
    assert adapter._VALUE_CONTEXT.profile["bytes_policy"] == _ATPROTO_BYTES_POLICY

    sync_codec = adapter.codec("com.atproto.sync.subscribeRepos#sync@/defs/sync")
    assert isinstance(sync_codec, adapter.ValueCodec)

    decoded_padded = sync_codec.decode(
        json.dumps(
            {
                "blocks": {"$bytes": "AQ=="},
                "did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
                "rev": "3jzfcijpj2z2a",
                "seq": 1,
                "time": "2026-10-05T00:00:00.000Z",
            }
        )
    )
    assert decoded_padded.blocks == b"\x01"
    assert json.loads(sync_codec.encode(decoded_padded)) == {
        "blocks": {"$bytes": "AQ"},
        "did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
        "rev": "3jzfcijpj2z2a",
        "seq": 1,
        "time": "2026-10-05T00:00:00.000Z",
    }

    for rejected in ("-_8=", "AR", "AR==", "AQ=", "AQ=ID", "A", "="):
        with pytest.raises(ValueFailure):
            sync_codec.decode(
                json.dumps(
                    {
                        "blocks": {"$bytes": rejected},
                        "did": "did:plc:ewvi7nxzyoun6zhxrhs64oiz",
                        "rev": "3jzfcijpj2z2a",
                        "seq": 1,
                        "time": "2026-10-05T00:00:00.000Z",
                    }
                )
            )

    sub = adapter.subscription("com.atproto.sync.subscribeRepos")
    assert sub is not None
    msg_type_id = sub["message"]["type_id"]
    msg_codec = adapter.codec(msg_type_id)
    assert isinstance(msg_codec, adapter.ValueCodec)

    padded_info = msg_codec.decoder(
        {
            "$type": "com.atproto.sync.subscribeRepos#info",
            "name": "FutureInfo",
            "extra": {"$bytes": "AQ=="},
        }
    )
    assert normalize_message(SubscribeReposMessage("#info", padded_info)) == {
        "kind": "message",
        "variant": "#info",
        "value": {
            "name": "FutureInfo",
            "extra": {"$bytes": "AQ"},
        },
    }

    for text, condition in (
        ("-_8=", BytesCodecCondition.INVALID_CHARACTER),
        ("AR", BytesCodecCondition.NON_ZERO_PADDING_BITS),
        ("AR==", BytesCodecCondition.NON_ZERO_PADDING_BITS),
        ("AQ=", BytesCodecCondition.PADDING_COUNT),
        ("AQ=ID", BytesCodecCondition.PADDING_POSITION),
        ("A", BytesCodecCondition.INVALID_LENGTH),
        ("=", BytesCodecCondition.PADDING_COUNT),
    ):
        with pytest.raises(_NormalizedBytesError) as exc_info:
            _normalize_bytes_wire({"extra": {"$bytes": text}})
        assert exc_info.value.cause.condition is condition
        assert exc_info.value.path == "/extra/$bytes"

        with patch.object(
            adapter.LEXICON_RUNTIME,
            "encode",
            return_value={"name": "FutureInfo", "extra": {"$bytes": text}},
        ):
            assert normalize_message(SubscribeReposMessage("#info", padded_info)) == {
                "kind": "failure",
                "operation": "com.atproto.sync.subscribeRepos",
                "phase": "message",
                "condition": condition.value,
                "offset": None,
                "path": "/extra/$bytes",
            }

    cid = CidLink(b"\x01\x71\x12\x20" + b"\x00" * 32)
    assert normalize_drisl(cid) == {
        "$link": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }
