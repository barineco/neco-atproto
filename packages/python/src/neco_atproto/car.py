from __future__ import annotations

from dataclasses import dataclass

from .drisl import CidLink, DecodeFailure, decode_prefix, failure, normalize_failure, read_cid, read_varint


_OPERATION = "com.atproto.sync.getRepo"


@dataclass(frozen=True, slots=True)
class CarLimits:
    max_bytes: int
    max_blocks: int
    max_block_bytes: int


@dataclass(frozen=True, slots=True)
class CarBlock:
    offset: int
    length: int
    cid: bytes
    data: bytes


@dataclass(frozen=True, slots=True)
class CarEnvelope:
    version: int
    roots: tuple[bytes, ...]
    blocks: tuple[CarBlock, ...]


def decode_car(data: bytes, limits: CarLimits) -> CarEnvelope | DecodeFailure:
    if len(data) > limits.max_bytes:
        return failure(_OPERATION, "limits", "max_bytes", None)
    prefix = read_varint(data, 0, len(data), _OPERATION, "car_header_varint")
    if isinstance(prefix, DecodeFailure):
        return prefix
    header_length, header_start = prefix
    header_end = header_start + header_length
    if header_end > len(data):
        return failure(_OPERATION, "car_header", "truncated_header", header_start)
    header = decode_prefix(data, header_start, header_end, _OPERATION, "car_header", dag_cbor=True)
    if isinstance(header, DecodeFailure):
        return header
    value, consumed = header
    if consumed != header_end:
        return failure(_OPERATION, "car_header", "trailing_bytes", consumed)
    if not isinstance(value, dict) or "version" not in value or "roots" not in value:
        return failure(_OPERATION, "car_header", "invalid_header", None)
    if type(value["version"]) is not int or value["version"] != 1:
        return failure(_OPERATION, "car_header", "invalid_version", None)
    roots = value["roots"]
    if not isinstance(roots, list) or not roots or any(not isinstance(root, CidLink) for root in roots):
        return failure(_OPERATION, "car_header", "invalid_roots", None)
    blocks = []
    offset = header_end
    while offset < len(data):
        section_start = offset
        prefix = read_varint(data, offset, len(data), _OPERATION, "car_section_varint")
        if isinstance(prefix, DecodeFailure):
            return prefix
        section_length, offset = prefix
        section_end = offset + section_length
        if section_end > len(data):
            return failure(_OPERATION, "car_section", "truncated_section", section_start)
        if len(blocks) >= limits.max_blocks:
            return failure(_OPERATION, "limits", "max_blocks", None)
        cid = read_cid(data, offset, section_end, _OPERATION, "car_cid")
        if isinstance(cid, DecodeFailure):
            return cid
        cid_bytes, payload_start = cid
        if section_end - payload_start > limits.max_block_bytes:
            return failure(_OPERATION, "limits", "max_block_bytes", None)
        blocks.append(CarBlock(section_start, section_end - section_start, cid_bytes, data[payload_start:section_end]))
        offset = section_end
    return CarEnvelope(1, tuple(root.cid for root in roots), tuple(blocks))


def normalize_car(value: CarEnvelope | DecodeFailure) -> dict[str, object]:
    if isinstance(value, DecodeFailure):
        return normalize_failure(value)
    return {"kind": "car", "version": value.version, "roots": [root.hex() for root in value.roots],
            "blocks": [{"offset": block.offset, "length": block.length, "cid": block.cid.hex(),
                        "data": block.data.hex()} for block in value.blocks]}
