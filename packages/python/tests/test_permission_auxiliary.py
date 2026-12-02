import pytest

from neco_atproto import PermissionDocument, PermissionDocumentFailure, adapter, admit_permission_set_document
from test_permission import _document


def _with_helper(schema):
    document = _document([])
    document["defs"]["helper"] = schema
    return document


@pytest.mark.parametrize("schema,suffix,condition", [
    ({"type": "object"}, "/properties", "MissingRequiredAttribute"),
    ({"type": "array"}, "/items", "MissingAttribute"),
    ({"type": "ref", "ref": "#main"}, "/type", "TypeContext"),
    ({"type": "integer", "minimum": "2"}, "/minimum", "AttributeType"),
    ({"type": "integer", "minimum": 2, "default": 1}, "/default", "InvalidDefault"),
    ({"type": "string", "format": "did", "default": "wrong"}, "/default", "InvalidDefault"),
])
def test_r2_auxiliary_counterexamples_match_core_pointer_and_condition(schema, suffix, condition):
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure("/defs/helper" + suffix, condition)


@pytest.mark.parametrize("kind", ["params", "permission", "unknown", "ref", "union"])
def test_definition_context_rejects_auxiliary_kinds(kind):
    assert admit_permission_set_document(_with_helper({"type": kind})) == PermissionDocumentFailure("/defs/helper/type", "TypeContext")


@pytest.mark.parametrize("schema", [
    {"type": "boolean", "default": True},
    {"type": "integer", "minimum": 2, "maximum": 3, "enum": [2, 3], "default": 2},
    {"type": "integer", "minimum": -(1 << 130), "default": 1 << 120},
    {"type": "string", "format": "did", "default": "did:plc:example"},
    {"type": "string", "format": "language", "default": "ja-JP"},
    {"type": "string", "format": "future-format", "default": "opaque future value"},
    {"type": "string", "minLength": 2, "maxLength": 2, "minGraphemes": 1, "maxGraphemes": 1, "const": "é"},
    {"type": "string", "maxGraphemes": 1, "default": "e\u0301"},
    {"type": "bytes", "minLength": 0, "maxLength": 2},
    {"type": "cid-link"},
    {"type": "blob", "accept": ["image/*", "*/*", "text/plain"], "maxSize": 0},
    {"type": "token", "description": "Symbol"},
    {"type": "object", "properties": {}},
    {"type": "object", "properties": {"value": {"type": "integer"}}, "required": ["value"], "nullable": ["value"]},
    {"type": "object", "properties": {"value": {"type": "unknown"}}},
    {"type": "object", "properties": {"value": {"type": "ref", "ref": "#helper"}}},
    {"type": "object", "properties": {"value": {"type": "union", "refs": [], "closed": False}}},
    {"type": "object", "properties": {"value": {"type": "union", "refs": ["#helper"], "closed": True}}},
    {"type": "array", "items": {"type": "string"}, "minLength": 0, "maxLength": 2},
    {"type": "array", "items": {"type": "array", "items": {"type": "integer"}}},
])
def test_valid_auxiliary_definitions_preserve_declared_schema(schema):
    document = _with_helper(schema)
    admitted = admit_permission_set_document(document)
    assert isinstance(admitted, PermissionDocument)
    assert admitted.declaration == document


@pytest.mark.parametrize("schema,suffix,condition", [
    ({"type": "boolean", "const": "true"}, "/const", "AttributeType"),
    ({"type": "boolean", "default": 1}, "/default", "AttributeType"),
    ({"type": "boolean", "const": True, "default": False}, "/default", "ExclusiveAttributes"),
    ({"type": "integer", "maximum": "3"}, "/maximum", "AttributeType"),
    ({"type": "integer", "minimum": True}, "/minimum", "AttributeType"),
    ({"type": "integer", "minimum": 3, "maximum": 2}, "", "InvalidConstraintRange"),
    ({"type": "integer", "enum": [1, True]}, "/enum/1", "AttributeType"),
    ({"type": "integer", "enum": [1, 1]}, "/enum", "DuplicateName"),
    ({"type": "integer", "enum": [1], "const": 2}, "/const", "InvalidDefault"),
    ({"type": "integer", "maximum": 2, "default": 3}, "/default", "InvalidDefault"),
    ({"type": "integer", "const": 2, "default": 2}, "/default", "ExclusiveAttributes"),
    ({"type": "string", "minLength": "1"}, "/minLength", "AttributeType"),
    ({"type": "string", "maxGraphemes": -1}, "/maxGraphemes", "InvalidConstraintRange"),
    ({"type": "string", "minGraphemes": 2, "maxGraphemes": 1}, "", "InvalidConstraintRange"),
    ({"type": "string", "format": 1}, "/format", "AttributeType"),
    ({"type": "string", "knownValues": [1]}, "/knownValues/0", "AttributeType"),
    ({"type": "string", "enum": ["one", "one"]}, "/enum", "DuplicateName"),
    ({"type": "string", "default": True}, "/default", "AttributeType"),
    ({"type": "string", "maxLength": 1, "default": "é"}, "/default", "InvalidDefault"),
    ({"type": "string", "minLength": 3, "const": "é"}, "/const", "InvalidDefault"),
    ({"type": "string", "enum": ["one"], "default": "two"}, "/default", "InvalidDefault"),
    ({"type": "string", "maxGraphemes": 1, "default": "one"}, "/default", "InvalidDefault"),
    ({"type": "string", "minGraphemes": 2, "default": "e\u0301"}, "/default", "InvalidDefault"),
    ({"type": "string", "format": "language", "default": "not_a_language"}, "/default", "InvalidDefault"),
    ({"type": "string", "format": "handle", "default": "invalid"}, "/default", "InvalidDefault"),
    ({"type": "string", "format": "nsid", "default": "invalid"}, "/default", "InvalidDefault"),
    ({"type": "string", "format": "datetime", "default": "wrong"}, "/default", "InvalidDefault"),
    ({"type": "bytes", "minLength": -1}, "/minLength", "InvalidConstraintRange"),
    ({"type": "bytes", "minLength": 2, "maxLength": 1}, "", "InvalidConstraintRange"),
    ({"type": "blob", "maxSize": "1"}, "/maxSize", "AttributeType"),
    ({"type": "blob", "maxSize": -1}, "/maxSize", "InvalidConstraintRange"),
    ({"type": "blob", "accept": "image/png"}, "/accept", "AttributeType"),
    ({"type": "blob", "accept": [1]}, "/accept/0", "AttributeType"),
    ({"type": "blob", "accept": ["invalid"]}, "/accept", "InvalidConstraintRange"),
    ({"type": "object", "properties": []}, "/properties", "AttributeType"),
    ({"type": "object", "properties": {}, "required": ["missing"]}, "/required", "PresenceName"),
    ({"type": "object", "properties": {}, "nullable": ["missing"]}, "/nullable", "PresenceName"),
    ({"type": "object", "properties": {}, "required": [1]}, "/required/0", "AttributeType"),
    ({"type": "object", "properties": {"value": {"type": "string"}}, "nullable": ["value", "value"]}, "/nullable", "DuplicateName"),
    ({"type": "array", "items": None}, "/items", "AttributeType"),
    ({"type": "array", "maxLength": True, "items": {"type": "string"}}, "/maxLength", "AttributeType"),
    ({"type": "array", "minLength": 3, "maxLength": 2, "items": {"type": "string"}}, "", "InvalidConstraintRange"),
    ({"type": "array", "items": {"type": "ref"}}, "/items/ref", "MissingAttribute"),
    ({"type": "array", "items": {"type": "ref", "ref": 1}}, "/items/ref", "AttributeType"),
    ({"type": "array", "items": {"type": "union"}}, "/items/refs", "MissingAttribute"),
    ({"type": "array", "items": {"type": "union", "refs": [1]}}, "/items/refs/0", "AttributeType"),
    ({"type": "array", "items": {"type": "union", "refs": ["#helper", "#helper"]}}, "/items/refs", "DuplicateName"),
    ({"type": "array", "items": {"type": "union", "refs": [], "closed": True}}, "/items/refs", "EmptyClosedUnion"),
    ({"type": "array", "items": {"type": "union", "refs": [], "closed": 1}}, "/items/closed", "AttributeType"),
])
def test_auxiliary_attributes_constraints_and_defaults_report_core_failure(schema, suffix, condition):
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure("/defs/helper" + suffix, condition)


@pytest.mark.parametrize("kind", ["object", "params", "token", "permission", "record", "query", "procedure", "subscription", "permission-set"])
@pytest.mark.parametrize("owner", ["object", "array"])
def test_field_and_item_context_rejects_schema_kinds(kind, owner):
    if owner == "object":
        schema = {"type": "object", "properties": {"value": {"type": kind}}}
        pointer = "/defs/helper/properties/value/type"
    else:
        schema = {"type": "array", "items": {"type": kind}}
        pointer = "/defs/helper/items/type"
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure(pointer, "TypeContext")


def test_default_format_validation_calls_the_public_supplier_profile(monkeypatch):
    calls = []
    original = adapter.recognize_format

    def recognize(name, text):
        calls.append((name, text))
        return original(name, text)

    monkeypatch.setattr(adapter, "recognize_format", recognize)
    assert admit_permission_set_document(_with_helper({"type": "string", "format": "did", "default": "wrong"})) == PermissionDocumentFailure("/defs/helper/default", "InvalidDefault")
    assert calls == [("did", "wrong")]


def test_unknown_format_keeps_declared_data_and_skips_value_format_validation(monkeypatch):
    original = adapter.recognize_format
    calls = []

    def recognize(name, text):
        calls.append((name, text))
        return original(name, text)

    monkeypatch.setattr(adapter, "recognize_format", recognize)
    document = _with_helper({"type": "string", "format": "future-format", "default": "future"})
    admitted = admit_permission_set_document(document)
    assert isinstance(admitted, PermissionDocument)
    assert admitted.declaration == document
    assert calls == []


@pytest.mark.parametrize("kind,field", [
    ("boolean", "const"), ("boolean", "default"),
    ("integer", "minimum"), ("integer", "maximum"), ("integer", "const"), ("integer", "default"), ("integer", "enum"),
    ("string", "format"), ("string", "minLength"), ("string", "maxLength"), ("string", "minGraphemes"), ("string", "maxGraphemes"),
    ("string", "const"), ("string", "default"), ("string", "enum"), ("string", "knownValues"),
    ("bytes", "minLength"), ("bytes", "maxLength"),
    ("blob", "accept"), ("blob", "maxSize"),
    ("object", "properties"), ("object", "required"), ("object", "nullable"),
    ("array", "items"), ("array", "minLength"), ("array", "maxLength"),
    ("ref", "ref"), ("union", "refs"), ("union", "closed"),
])
def test_null_known_auxiliary_attribute_is_rejected_at_its_exact_pointer(kind, field):
    schema = {"type": kind}
    if kind == "object":
        schema["properties"] = {}
    elif kind == "array":
        schema["items"] = {"type": "string"}
    elif kind == "union":
        schema["refs"] = []
    schema[field] = None
    pointer = "/defs/helper/" + field
    if kind in ("ref", "union"):
        schema = {"type": "array", "items": schema}
        pointer = "/defs/helper/items/" + field
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure(pointer, "AttributeType")


@pytest.mark.parametrize("schema,suffix,condition", [
    ({"type": "integer", "minimum": "bad", "default": "bad"}, "/minimum", "AttributeType"),
    ({"type": "string", "minLength": -1, "maxLength": "bad"}, "/minLength", "InvalidConstraintRange"),
    ({"type": "string", "enum": ["same", "same"], "default": 1}, "/enum", "DuplicateName"),
    ({"type": "object", "properties": {}, "required": ["missing"], "nullable": [1]}, "/nullable/0", "AttributeType"),
])
def test_auxiliary_multiple_violations_follow_core_validation_order(schema, suffix, condition):
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure("/defs/helper" + suffix, condition)


def test_grapheme_constraint_uses_public_supplier_grapheme_count(monkeypatch):
    calls = []
    original = adapter.grapheme_count

    def count(text):
        calls.append(text)
        return original(text)

    monkeypatch.setattr(adapter, "grapheme_count", count)
    schema = {"type": "string", "minGraphemes": 2, "default": "e\u0301"}
    assert admit_permission_set_document(_with_helper(schema)) == PermissionDocumentFailure("/defs/helper/default", "InvalidDefault")
    assert calls == ["e\u0301"]


@pytest.mark.parametrize("pattern", ["*", "*/*", "image/*", "image/png", "application/vnd.test+json"])
def test_at_mime_patterns_are_admitted(pattern):
    document = _with_helper({"type": "blob", "accept": [pattern]})
    assert isinstance(admit_permission_set_document(document), PermissionDocument)


@pytest.mark.parametrize("pattern", ["", "image", "*/png", "image/", "/png", "image/p ng", "image/png/extra"])
def test_invalid_at_mime_patterns_preserve_admission_pointer(pattern):
    document = _with_helper({"type": "blob", "accept": [pattern]})
    assert admit_permission_set_document(document) == PermissionDocumentFailure(
        "/defs/helper/accept", "InvalidConstraintRange"
    )
