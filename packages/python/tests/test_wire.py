import json
from urllib.parse import parse_qs

import pytest

from neco_atproto import (
    DeclaredErrorResult, DecodedOutput, ErrorSchemaViolation, NonJsonFailure,
    OperationValue, UNIT, UnknownErrorResult, WireFailure, WireRequest,
    adapter, decode_error, decode_output, encode_query, encode_request,
    normalize_error, normalize_operation, normalize_output, normalize_request,
    operation_value,
)


def _operation(identity):
    value = operation_value(identity)
    assert isinstance(value, OperationValue)
    return value


def _params(operation, wire):
    return adapter.codec(operation.declaration["params"]).decoder(wire)


def _input(operation, wire):
    return adapter.codec(operation.declaration["input"]["type_id"]).decoder(wire)


def test_query_defaults_do_not_replace_explicit_values_and_arrays_repeat_in_order():
    operation = _operation("app.bsky.feed.searchPosts")
    params = _params(operation, {"q": "猫 &+", "tag": ["one two", "é", "one two"]})
    query = encode_query(operation, params)
    assert isinstance(query, str)
    assert parse_qs(query) == {"q": ["猫 &+"], "sort": ["latest"], "limit": ["25"], "tag": ["one two", "é", "one two"]}
    explicit = _params(operation, {"q": "hello", "sort": "future", "limit": 100, "tag": []})
    query = encode_query(operation, explicit)
    assert parse_qs(query) == {"q": ["hello"], "sort": ["future"], "limit": ["100"]}


@pytest.mark.parametrize("reverse", [True, False])
def test_query_booleans_use_xrpc_text(reverse):
    operation = _operation("com.atproto.repo.listRecords")
    params = _params(operation, {"repo": "did:plc:example", "collection": "app.bsky.feed.post", "reverse": reverse})
    query = encode_query(operation, params)
    assert parse_qs(query)["reverse"] == ["true" if reverse else "false"]
    assert parse_qs(query)["limit"] == ["50"]


def test_subscription_encodes_connection_parameters_as_get_request():
    operation = _operation("com.atproto.sync.subscribeRepos")
    request = encode_request(operation, _params(operation, {"cursor": 9223372036854775807}))
    assert isinstance(request, WireRequest)
    assert normalize_request(request) == {
        "method": "GET", "path": "/xrpc/com.atproto.sync.subscribeRepos",
        "query": "cursor=9223372036854775807", "body_encoding": None,
        "content_type": None, "body": {"kind": "empty", "hex": ""},
    }
    value = normalize_operation(operation)
    assert value["effect_class"] == "S-FRAME"
    assert value["output_schema_identity"] == "com.atproto.sync.subscribeRepos#main/message/schema"
    assert value["failure_phases"] == ["parameters", "message", "errors"]
    assert value["auth"] == "none"


def test_procedure_serializes_generated_input_without_inventing_optional_fields():
    operation = _operation("com.atproto.server.createSession")
    supplied = {"identifier": "example.test", "password": "é &+", "allowTakendown": True}
    request = encode_request(operation, body=_input(operation, supplied))
    assert isinstance(request, WireRequest)
    assert request.method == "POST"
    assert request.path == "/xrpc/com.atproto.server.createSession"
    assert request.query == ""
    assert request.content_type == request.body_encoding == "application/json"
    assert json.loads(request.body) == supplied
    wrong = encode_request(operation, body={"identifier": "example.test", "password": "x"})
    assert isinstance(wrong, WireFailure)
    assert wrong.phase == "input"
    assert wrong.type_id == operation.declaration["input"]["type_id"]
    assert wrong.origins[0]["source"]["path"] == operation.declaration["source"]["source"]["path"]
    assert wrong.origins[0]["locator"] == ["/defs/main/input/schema"]


def test_binary_body_and_output_remain_opaque_bytes():
    raw = b"\x00\xffnot CAR or JSON"
    operation = _operation("com.atproto.repo.uploadBlob")
    request = encode_request(operation, body=raw, content_type="image/png")
    assert isinstance(request, WireRequest)
    assert request.body is raw
    assert request.content_type == "image/png"
    assert request.body_encoding == "*/*"
    assert normalize_request(request)["body"] == {"kind": "bytes", "hex": raw.hex()}
    missing = encode_request(operation, body=raw)
    assert isinstance(missing, WireFailure)
    assert missing.condition == "content-type-required"
    operation = _operation("com.atproto.sync.getRepo")
    output = decode_output(operation, "application/vnd.ipld.car", raw)
    assert isinstance(output, DecodedOutput)
    assert output.value is raw
    assert normalize_output(output)["body"] == {"kind": "bytes", "hex": raw.hex()}


@pytest.mark.parametrize("content_type", [
    "application/vnd.ipld.car",
    "application/vnd.ipld.car; version=1",
    "Application/Vnd.Ipld.Car; version=1",
])
def test_binary_output_accepts_declared_mime_with_parameters(content_type):
    raw = b"\x00\xffnot CAR or JSON"
    output = decode_output(_operation("com.atproto.sync.getRepo"), content_type, raw)
    assert isinstance(output, DecodedOutput)
    assert output.value is raw


@pytest.mark.parametrize("content_type", ["application/json", "text/plain", None])
def test_binary_output_rejects_mismatched_mime_with_transport_evidence(content_type):
    operation = _operation("com.atproto.sync.getRepo")
    raw = b"\x00\xffnot CAR or JSON"
    output = decode_output(operation, content_type, raw)
    assert isinstance(output, WireFailure)
    assert output.operation_identity == operation.operation_identity
    assert output.phase == "output"
    assert output.condition == "content-type-mismatch"
    assert output.type_id == operation.declaration["output"]["type_id"]
    assert output.raw_body is raw


def test_json_output_restores_generated_type_and_rejects_invalid_schema_with_origin():
    operation = _operation("app.bsky.feed.searchPosts")
    raw = b'{"posts":[],"hitsTotal":7,"future":{"x":null}}'
    decoded = decode_output(operation, "Application/JSON; charset=utf-8", raw)
    assert isinstance(decoded, DecodedOutput)
    assert decoded.value.posts == []
    assert decoded.value.hitsTotal == 7
    assert normalize_output(decoded)["body"] == {"kind": "json", "value": json.loads(raw)}
    invalid = decode_output(operation, "application/json", b'{"posts":1}')
    assert isinstance(invalid, WireFailure)
    assert invalid.phase == "output" and invalid.path == "/posts"
    assert invalid.raw_body == b'{"posts":1}'
    assert invalid.origins[0]["source"]["path"] == operation.declaration["source"]["source"]["path"]
    assert invalid.origins[0]["locator"] == ["/defs/main/output/schema/properties/posts"]
    malformed = decode_output(operation, "application/json", b'{"posts":')
    assert isinstance(malformed, WireFailure)
    assert malformed.condition == "non_json"
    assert malformed.raw_body == b'{"posts":'


def test_absent_output_accepts_empty_body_and_rejects_unexpected_bytes():
    operation = _operation("com.atproto.server.deleteSession")
    decoded = decode_output(operation, None, b"")
    assert isinstance(decoded, DecodedOutput) and decoded.value is UNIT and decoded.json_value is None
    invalid = decode_output(operation, None, b"unexpected")
    assert isinstance(invalid, WireFailure)
    assert invalid.phase == "output" and invalid.raw_body == b"unexpected"
    assert invalid.response_kind == "schema"


def test_decode_output_projections_and_response_kinds():
    operation = _operation("app.bsky.actor.getProfile")
    raw = b'{"did":"did:plc:alice","handle":"alice.test","followersCount":9007199254740993}'
    ok_out = decode_output(operation, "Application/JSON; Charset=UTF-8", raw)
    assert isinstance(ok_out, DecodedOutput)
    assert ok_out.value.followersCount == 9007199254740993
    assert ok_out.json_value == {"did": "did:plc:alice", "handle": "alice.test", "followersCount": 9007199254740993}

    ct_err = decode_output(operation, "text/html", raw)
    assert isinstance(ct_err, WireFailure) and ct_err.response_kind == "content_type"
    latin1_err = decode_output(operation, "application/json; charset=latin1", raw)
    assert isinstance(latin1_err, WireFailure) and latin1_err.response_kind == "content_type"
    utf8_err = decode_output(operation, "application/json", b"\xff\xfe")
    assert isinstance(utf8_err, WireFailure) and utf8_err.response_kind == "utf8"
    empty_err = decode_output(operation, "application/json", b"")
    assert isinstance(empty_err, WireFailure) and empty_err.response_kind == "syntax"
    dup_err = decode_output(operation, "application/json", b'{"did":"a","did":"b"}')
    assert isinstance(dup_err, WireFailure) and dup_err.response_kind == "syntax"
    schema_err = decode_output(operation, "application/json", b"{}")
    assert isinstance(schema_err, WireFailure) and schema_err.response_kind == "schema"

    repo_op = _operation("com.atproto.sync.getRepo")
    repo_mismatch = decode_output(repo_op, "text/plain", b"\x01\x02")
    assert isinstance(repo_mismatch, WireFailure) and repo_mismatch.response_kind == "content_type"


@pytest.mark.parametrize("message", [None, "failure é"])
def test_declared_error_and_unknown_error_have_distinct_results(message):
    operation = _operation("app.bsky.feed.searchPosts")
    for name, declared in (("BadQueryString", True), ("future", False)):
        wire = {"error": name}
        if message is not None:
            wire["message"] = message
        raw = json.dumps(wire, ensure_ascii=False).encode()
        decoded = decode_error(operation, 503, "application/json; charset=utf-8", raw)
        assert decoded.error == name and decoded.message == message
        normalized = normalize_error(decoded)
        assert type(normalized["error"]) is str
        assert normalized["message"] is None if message is None else type(normalized["message"]) is str
        if declared:
            assert isinstance(decoded, DeclaredErrorResult)
        else:
            assert isinstance(decoded, UnknownErrorResult)
            assert decoded.raw_body is raw and decoded.status == 503
            assert normalize_error(decoded)["raw_body"] == raw.hex()


@pytest.mark.parametrize("body,field,condition", [
    ({}, "/error", "required"),
    ({"error": None}, "/error", "type"),
    ({"error": 1}, "/error", "type"),
    ({"error": "BadQueryString", "message": None}, "/message", "type"),
    ({"error": "BadQueryString", "message": 1}, "/message", "type"),
    ({"error": "bad name"}, "/error", "no_whitespace"),
    ({"error": "bad\tname"}, "/error", "no_whitespace"),
    ({"error": "Érror"}, "/error", "ascii"),
])
def test_error_schema_failures_preserve_status_raw_body_and_violated_condition(body, field, condition):
    operation = _operation("app.bsky.feed.searchPosts")
    raw = json.dumps(body, ensure_ascii=False).encode()
    decoded = decode_error(operation, 400, "application/json", raw)
    assert isinstance(decoded, ErrorSchemaViolation)
    assert decoded.raw_body is raw and decoded.status == 400
    assert decoded.type_id == adapter.DEFINITION_TYPE_IDS["neco.atproto.xrpc#errorBody"][0]
    assert normalize_error(decoded) == {
        "kind": "schema_violation", "operation_identity": operation.operation_identity,
        "field": field, "condition": condition, "status": 400, "raw_body": raw.hex(),
    }
    if condition in ("required", "type"):
        assert decoded.origins[0]["source"]["path"] == "codegen/declarations/xrpc.json"


@pytest.mark.parametrize("content_type,raw", [
    ("text/html", b"<html>bad gateway</html>"),
    ("application/json", b"\xff"),
    ("application/json", b'{"error":'),
    ("application/json", b"[]"),
    ("application/json", b"null"),
    ("application/json", b""),
])
def test_non_json_failure_keeps_transport_evidence(content_type, raw):
    decoded = decode_error(_operation("app.bsky.feed.searchPosts"), 502, content_type, raw)
    assert isinstance(decoded, NonJsonFailure)
    assert decoded.raw_body is raw and decoded.status == 502
    assert decoded.content_type == content_type


def test_unknown_identity_is_failure_even_when_identity_names_a_value_definition():
    for identity in ("example.unknown.operation", "neco.atproto.xrpc#errorBody"):
        failure = operation_value(identity)
        assert isinstance(failure, WireFailure)
        assert failure.operation_identity == identity and failure.phase == "operation"


@pytest.mark.parametrize("unknown", [True, None, {"nested": []}, [None]])
def test_query_ignores_unknown_fields_without_losing_defaults(unknown):
    operation = _operation("app.bsky.feed.getTimeline")
    params = _params(operation, {"future": unknown, "cursor": "next"})
    assert parse_qs(encode_query(operation, params)) == {"limit": ["50"], "cursor": ["next"]}


@pytest.mark.parametrize("content_type", ["text/plain", "", "application/octet-stream"])
def test_error_classification_uses_json_body_independently_of_content_type(content_type):
    operation = _operation("com.atproto.repo.getRecord")
    for raw, expected in [
        (b'{"error":"RecordNotFound"}', DeclaredErrorResult),
        (b'{"error":"FutureError"}', UnknownErrorResult),
        (b'{"error":17}', ErrorSchemaViolation),
    ]:
        result = decode_error(operation, 400, content_type, raw)
        assert isinstance(result, expected)
        if isinstance(result, (UnknownErrorResult, ErrorSchemaViolation)):
            assert result.status == 400 and result.raw_body is raw


def test_request_content_type_matches_encoding_and_preserves_chosen_mime():
    operation = _operation("com.atproto.server.createSession")
    body = _input(operation, {"identifier": "alice.test", "password": "secret"})
    invalid = encode_request(operation, body=body, content_type="text/plain")
    assert isinstance(invalid, WireFailure)
    assert invalid.phase == "input" and invalid.condition == "content-type-mismatch"
    request = encode_request(operation, body=body, content_type="Application/JSON; charset=utf-8")
    assert isinstance(request, WireRequest)
    assert request.content_type == "Application/JSON; charset=utf-8"
    upload = _operation("com.atproto.repo.uploadBlob")
    invalid = encode_request(upload, body=b"raw", content_type="*/*")
    assert isinstance(invalid, WireFailure)
    assert invalid.condition == "content-type-required"


def test_output_identity_selects_its_own_schema():
    raw = b'{"preferences":[],"did":"did:plc:example"}'
    valid = decode_output(_operation("app.bsky.actor.getPreferences"), "application/json", raw)
    assert isinstance(valid, DecodedOutput)
    invalid = decode_output(_operation("com.atproto.server.getSession"), "application/json", raw)
    assert isinstance(invalid, WireFailure)
    assert invalid.phase == "output" and invalid.path == "/handle"


@pytest.mark.parametrize("identity", tuple(adapter.OPERATIONS) + tuple(adapter.SUBSCRIPTIONS))
def test_all_operation_values_use_adapter_types_sources_auth_and_http_descriptor(identity):
    operation = _operation(identity)
    declaration = adapter.operation(identity) or adapter.subscription(identity)
    assert operation.declaration is declaration
    assert operation.auth == declaration["auth_basis"]["status"]
    assert operation_value(identity).source_revision == declaration["source"]["source"]["revision"]
    assert operation.params_present is (adapter.type_descriptor(declaration["params"]).kind != "Unit")
    normalized = normalize_operation(operation)
    assert normalized["input_schema_identity"] == [
        reference.split("@")[0].split("#")[0] + "#" + reference.split("@")[1].removeprefix("/defs/")
        for reference in operation.input_type_ids
    ]
    for reference, source in zip(operation.input_type_ids, normalized["input_provenance"], strict=True):
        origins = adapter.origins_for(reference)
        assert len(origins) == 1
        assert source["revision"] == origins[0]["source"]["revision"]
        assert source["path"] == origins[0]["source"]["path"]
        assert source["schema_pointer"] == origins[0]["locator"][0]


def test_external_auth_conditions_remain_pure_unbound_descriptors():
    assert len(adapter.OPERATIONS) == 63
    assert len(adapter.SUBSCRIPTIONS) == 1
    assert set(adapter.AUTH_BASIS) == set(adapter.OPERATIONS) | set(adapter.SUBSCRIPTIONS)
    assert all(basis["owner"] == "SDK route policy" and basis["evidence"] for basis in adapter.AUTH_BASIS.values())
    assert {identity: adapter.AUTH_BASIS[identity]["status"] for identity in (
        "app.bsky.feed.getTimeline", "app.bsky.actor.getProfile",
        "com.atproto.identity.resolveHandle", "com.atproto.sync.subscribeRepos")} == {
        "app.bsky.feed.getTimeline": "required", "app.bsky.actor.getProfile": "optional",
        "com.atproto.identity.resolveHandle": "none", "com.atproto.sync.subscribeRepos": "none"}
    assert len(adapter.EXTERNAL_CATALOG["conditions"]) == 12
    assert adapter.EXTERNAL_CATALOG["bindings"] == []
    assert all(operation["external_outcomes"] == [] for operation in adapter.OPERATIONS.values())
    for condition in adapter.EXTERNAL_CATALOG["conditions"]:
        assert condition["specification"]["source"]["repository"]
        assert condition["specification"]["source"]["revision"]
        assert condition["specification"]["source"]["path"]
        assert condition["specification"]["locator"][0] == "section"


@pytest.mark.parametrize("failure_type", [adapter.UnknownType, adapter.NonCodec])
@pytest.mark.parametrize("phase", ["parameters", "input", "output"])
def test_dispatch_failure_retains_typed_noncodec_or_unknown_type(failure_type, phase, monkeypatch):
    operation = _operation("com.atproto.server.createSession")
    original = adapter.codec
    type_id = operation.declaration["params"] if phase == "parameters" else operation.declaration[phase]["type_id"]
    cause = failure_type(type_id) if failure_type is adapter.UnknownType else failure_type(type_id, "marker")
    monkeypatch.setattr(adapter, "codec", lambda identity: cause if identity == type_id else original(identity))
    if phase == "parameters":
        result = encode_query(operation)
    elif phase == "input":
        result = encode_request(operation)
    else:
        result = decode_output(operation, "application/json", b"{}")
    assert isinstance(result, WireFailure)
    assert result.cause is cause
    assert result.type_id == type_id
    assert result.condition == failure_type.__name__
    assert result.phase == phase
