from __future__ import annotations

from dataclasses import dataclass
import gzip
from importlib import resources
import json
from typing import Callable, Literal, TypedDict
from necoherence.signature_values import ValueContext, ValueFailure, decode_wire_json, encode_wire_json, format_accepts_fast as _format_accepts_fast, grapheme_length as _grapheme_length

from . import lexicon

class SourceIdentity(TypedDict):
    repository: str
    revision: str
    path: str
    content_digest: str

class Origin(TypedDict):
    source: SourceIdentity
    locator: list[str]

class AuthBasis(TypedDict):
    status: Literal["required", "optional", "none"]
    owner: str
    evidence: str
    origins: list[Origin]

class Body(TypedDict):
    type_id: str
    encoding: str | None

class DeclaredError(TypedDict):
    name: str
    outcome_id: str
    type_id: str
    source: Origin

class Operation(TypedDict):
    identity: str
    kind: Literal["query", "procedure"]
    effect_class: str
    method: str
    path: str
    params: str
    input: Body
    output: Body
    declared_errors: list[DeclaredError]
    source: Origin
    auth_basis: AuthBasis
    external_outcomes: list[str]

class Subscription(TypedDict):
    identity: str
    method: str
    path: str
    params: str
    message: Body
    declared_errors: list[DeclaredError]
    source: Origin
    auth_basis: AuthBasis

class PermissionInterpretation(TypedDict):
    status: Literal["understood", "pending", "ignored", "declared-data"]
    reason: dict
    declaration: object
    unknown: dict[str, object]
    understood: dict | None

class PermissionSet(TypedDict):
    identity: str
    marker_type: str
    permissions: list[PermissionInterpretation]

_GRAPH_BYTES: bytes = resources.files("neco_atproto").joinpath("lexicon.graph.json.gz").read_bytes()
LEXICON_RUNTIME = lexicon.initialize_from_bytes(_GRAPH_BYTES)
SIGNATURE_LIBRARY: dict = LEXICON_RUNTIME.checked.input["signatures"]
_VALUE_CONTEXT = ValueContext(LEXICON_RUNTIME.checked.graph)
ADAPTER_JSON: str = gzip.decompress(resources.files("neco_atproto").joinpath("adapter_library.json.gz").read_bytes()).decode("utf-8")
LIBRARY: dict = json.loads(ADAPTER_JSON)

@dataclass(frozen=True)
class TypeDescriptor:
    type_id: str
    kind: str
    field_names: tuple[str, ...]
    wire_tags: tuple[str, ...]
    encoding: str | None

def _build_descriptors(signature: dict) -> dict[str, TypeDescriptor]:
    values: dict[str, TypeDescriptor] = {}
    for node in signature["nodes"]:
        shape = node["shape"]
        kind = shape["tag"]
        field_names = tuple(field["wire_name"] for field in shape["value"]["fields"]) if kind == "Product" else ()
        if kind == "TaggedUnion":
            wire_tags = tuple(branch["wire_tag"] for branch in shape["value"]["branches"] if branch["selector"]["tag"] == "InternalTag")
        elif kind == "Sealed":
            wire_tags = (shape["fields"]["tag"],)
        else:
            wire_tags = ()
        encoding = shape["fields"]["encoding"] if kind == "RawBody" else None
        values[node["id"]] = TypeDescriptor(node["id"], kind, field_names, wire_tags, encoding)
    return values

def _build_origins(signature: dict) -> dict[str, tuple[Origin, ...]]:
    types = {node["id"]: node["shape"] for node in signature["nodes"]}
    type_origins = {binding["target"]["value"]: binding["origins"] for binding in signature["provenance"] if binding["target"]["tag"] == "Type"}
    def_origins = {binding["target"]["value"]: binding["origins"] for binding in signature["provenance"] if binding["target"]["tag"] == "Definition"}
    associations: dict[str, list[str]] = {}
    for definition in signature["definitions"]:
        shape = definition["shape"]
        if shape["tag"] in ("Value", "Message"):
            ids = [shape["value"]]
        elif shape["tag"] == "Operation":
            ids = [port["contract"]["type_id"] for port in shape["value"]["inputs"]] + [port["contract"]["type_id"] for outcome in shape["value"]["outcomes"] for port in outcome["value_ports"]]
        else:
            ids = []
        for identity in ids:
            associations.setdefault(identity, []).append(definition["id"])
    memo: dict[str, tuple[Origin, ...]] = {}
    def resolve(identity: str, seen: frozenset[str]) -> tuple[Origin, ...]:
        if identity in memo:
            return memo[identity]
        if identity in seen or identity not in types:
            return ()
        direct = type_origins.get(identity)
        if direct:
            result = tuple(direct)
            memo[identity] = result
            return result
        shape = types[identity]
        if shape["tag"] == "Alias":
            resolved = resolve(shape["fields"]["target"], seen | {identity})
            if resolved:
                memo[identity] = resolved
                return resolved
        values: list[Origin] = []
        for definition in associations.get(identity, ()):
            for origin in def_origins.get(definition, ()):
                if origin not in values:
                    values.append(origin)
        result = tuple(values)
        memo[identity] = result
        return result
    return {identity: resolve(identity, frozenset()) for identity in types}

TYPE_DESCRIPTORS: dict[str, TypeDescriptor] = _build_descriptors(SIGNATURE_LIBRARY)
ORIGINS: dict[str, tuple[Origin, ...]] = _build_origins(SIGNATURE_LIBRARY)

def type_descriptor(type_id: str) -> TypeDescriptor | None:
    return TYPE_DESCRIPTORS.get(type_id)

def origins_for(type_id: str) -> tuple[Origin, ...]:
    return ORIGINS.get(type_id, ())

@dataclass(frozen=True)
class ValueCodec:
    type_id: str
    decoder: Callable
    encoder: Callable
    defaults: Callable
    descriptor: TypeDescriptor

    def decode(self, wire):
        return self.decoder(decode_wire_json(wire))
    def encode(self, value):
        return encode_wire_json(self.encoder(value))
    def decode_with_defaults(self, wire):
        return self.defaults(wire)

@dataclass(frozen=True)
class NonCodec:
    type_id: str
    reason: str

@dataclass(frozen=True)
class UnknownType:
    type_id: str

NON_CODECS: dict[str, str] = {item["marker_type"]: "permission-set Unit marker" for item in LIBRARY["permission_sets"]}
for _node in SIGNATURE_LIBRARY["nodes"]:
    if _node["shape"]["tag"] == "Opaque":
        NON_CODECS[_node["id"]] = "opaque type without value codec"

def _make_value_codec(identity: str) -> ValueCodec:
    return ValueCodec(
        identity,
        lambda raw, _id=identity: LEXICON_RUNTIME.decode_exact(_id, raw),
        lambda value, _id=identity: LEXICON_RUNTIME.encode(_id, value),
        lambda wire, _id=identity: LEXICON_RUNTIME.decode_with_defaults(_id, wire),
        TYPE_DESCRIPTORS[identity],
    )

CODECS: dict[str, ValueCodec] = {
    identity: _make_value_codec(identity)
    for identity in TYPE_DESCRIPTORS
    if identity not in NON_CODECS
}
SCHEMA: str = LIBRARY["schema"]
IDENTITY: str = LIBRARY["identity"]
REVISION: str = LIBRARY["revision"]
SOURCES: tuple[SourceIdentity, ...] = tuple(LIBRARY["sources"])
DEFINITIONS = {item["identity"]: item for item in LIBRARY["definitions"]}
OPERATIONS: dict[str, Operation] = {item["identity"]: item for item in LIBRARY["operations"]}
SUBSCRIPTIONS: dict[str, Subscription] = {item["identity"]: item for item in LIBRARY["subscriptions"]}
PERMISSION_SETS: dict[str, PermissionSet] = {item["identity"]: item for item in LIBRARY["permission_sets"]}
GROUPS = {item["id"]: item for item in SIGNATURE_LIBRARY["groups"]}
ANNOTATIONS = tuple(SIGNATURE_LIBRARY["annotations"])
AUTH_BASIS = {identity: item["auth_basis"] for table in (OPERATIONS, SUBSCRIPTIONS) for identity, item in table.items()}
REFRESH_AUTH_OPERATIONS: frozenset[str] = frozenset(("com.atproto.server.deleteSession", "com.atproto.server.refreshSession"))
EXTERNAL_CATALOG = LIBRARY["external"]
UNSUPPORTED_ATTRIBUTES = tuple(LIBRARY["unsupported_attributes"])
SEMANTIC_ISSUES = tuple(LIBRARY["semantic_issues"])
CONSTRAINTS = tuple(LIBRARY["constraints"])
DEFINITION_TYPE_IDS = {
    item["id"]: (
        (item["shape"]["value"],)
        if item["shape"]["tag"] in ("Value", "Message")
        else tuple(port["contract"]["type_id"] for port in item["shape"]["value"]["inputs"])
        + tuple(port["contract"]["type_id"] for outcome in item["shape"]["value"]["outcomes"] for port in outcome["value_ports"])
        if item["shape"]["tag"] == "Operation"
        else ()
    )
    for item in SIGNATURE_LIBRARY["definitions"]
}

def codec(type_id: str) -> ValueCodec | NonCodec | UnknownType:
    if type_id in CODECS:
        return CODECS[type_id]
    if type_id in NON_CODECS:
        return NonCodec(type_id, NON_CODECS[type_id])
    return UnknownType(type_id)

def operation(identity: str) -> Operation | None:
    return OPERATIONS.get(identity)

def subscription(identity: str) -> Subscription | None:
    return SUBSCRIPTIONS.get(identity)

def permission_set(identity: str) -> PermissionSet | None:
    return PERMISSION_SETS.get(identity)

def declaration(identity: str):
    return DEFINITIONS.get(identity)

def group(identity: str):
    return GROUPS.get(identity)

def annotations_for(target: dict) -> tuple[dict, ...]:
    return tuple(item for item in ANNOTATIONS if item["target"] == target)
class GraphemeComponent(TypedDict):
    unicode_version: str
    uax29_revision: str
    cluster_profile: str
class GraphemeSource(TypedDict):
    role: str
    origin: Origin
class GraphemeProfile(TypedDict):
    component: GraphemeComponent
    table_sha256: str
    sources: tuple[GraphemeSource, ...]
def grapheme_profile() -> GraphemeProfile:
    rules = _VALUE_CONTEXT.profile["grapheme_rules"]
    if rules is None:
        raise ValueFailure("", (), "MissingGraphemeRules", None)
    return {"component": dict(rules["component"]), "table_sha256": rules["table_sha256"], "sources": tuple({"role": source["role"], "origin": {"source": dict(source["origin"]["source"]), "locator": list(source["origin"]["locator"])}} for source in rules["sources"])}
def format_defined(name: str) -> bool:
    return any(binding["name"] == name for binding in _VALUE_CONTEXT.profile["format_bindings"])
def recognize_format(name: str, text: str) -> bool | None:
    binding = next((binding for binding in _VALUE_CONTEXT.profile["format_bindings"] if binding["name"] == name), None)
    return None if binding is None else _format_accepts_fast(_VALUE_CONTEXT.profile["grapheme_rules"], binding["rule"], text)
def grapheme_count(text: str) -> int:
    rules = _VALUE_CONTEXT.profile["grapheme_rules"]
    if rules is None:
        raise ValueFailure("", (), "MissingGraphemeRules", None)
    return _grapheme_length(rules, text)
def validate_record_key(type_id: str, key: str) -> str:
    record = next((record for record in LIBRARY["records"] if record["type_id"] == type_id), None)
    if record is None:
        raise ValueFailure(type_id, (), "RecordType", key)
    rule = record["key_rule"]
    specialized = rule == "any" or rule in ("tid", "nsid") and recognize_format("key:" + rule, key) is True or rule.startswith("literal:") and key == rule[8:]
    if recognize_format("record-key", key) is not True or not specialized:
        raise ValueFailure(type_id, (), "InvalidRecordKey", key)
    return key
def lookup_type(target_id: str):
    return LEXICON_RUNTIME.lookup_type(target_id)
def lookup_definition(target_id: str):
    return lexicon.lookup_definition(target_id)
def validate_value(target_id: str, raw):
    return LEXICON_RUNTIME.validate_value(target_id, raw)
MATERIALIZATION_MANIFEST = lexicon.MATERIALIZATION_MANIFEST
MATERIALIZED_SCOPE_DIGEST = lexicon.MATERIALIZED_SCOPE_DIGEST
materialization_requirement = lexicon.materialization_requirement
initialize_with_requirement = lexicon.initialize_with_requirement
