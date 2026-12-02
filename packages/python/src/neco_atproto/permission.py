from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from enum import Enum
import re
from typing import TypeAlias

from necoherence.signature_values import DecimalLiteral, integer

from . import adapter


@dataclass(frozen=True, slots=True)
class Unavailable:
    pass


@dataclass(frozen=True, slots=True)
class Resolved:
    audience: str | None = None


IncludeContext: TypeAlias = Unavailable | Resolved


class Authorization(str, Enum):
    Allowed = "allowed"
    Denied = "denied"
    Unresolved = "unresolved"


class PermissionDomain(str, Enum):
    PermissionSet = "permission-set"
    Granular = "granular"
    DeclaredData = "declared-data"


class RepoAction(str, Enum):
    Create = "create"
    Update = "update"
    Delete = "delete"


@dataclass(frozen=True, slots=True)
class RepoRequest:
    collection: str
    action: RepoAction


@dataclass(frozen=True, slots=True)
class RpcRequest:
    lxm: str
    aud: str


PermissionRequest: TypeAlias = RepoRequest | RpcRequest


@dataclass(frozen=True, slots=True)
class PermissionDocumentFailure:
    pointer: str
    condition: str


@dataclass(frozen=True, slots=True)
class PermissionDocument:
    identity: str
    permissions: tuple[object, ...]
    declaration: object


@dataclass(frozen=True, slots=True)
class PermissionSetValue:
    identity: str
    marker_type: str
    permissions: tuple[adapter.PermissionInterpretation, ...]


def _adapter_exact(wire: object) -> object:
    if not isinstance(wire, dict) or not isinstance(wire.get("kind"), str):
        raise ValueError("ExactJson requires a kind")
    kind = wire["kind"]
    if kind == "null" and set(wire) == {"kind"}:
        return None
    if set(wire) != {"kind", "value"}:
        raise ValueError("invalid ExactJson fields")
    value = wire["value"]
    if kind == "boolean" and type(value) is bool or kind == "string" and isinstance(value, str):
        return value
    if kind == "integer" and isinstance(value, str) and re.fullmatch(r"0|-?[1-9][0-9]*", value):
        return integer(value)
    if kind == "decimal" and isinstance(value, str) and re.fullmatch(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", value) and ("." in value or "e" in value.lower()):
        return DecimalLiteral(value)
    if kind == "array" and isinstance(value, list):
        return [_adapter_exact(item) for item in value]
    if kind == "object" and isinstance(value, list):
        members = {}
        for item in value:
            if not isinstance(item, dict) or set(item) != {"key", "value"} or not isinstance(item["key"], str):
                raise ValueError("invalid ExactJson member")
            if item["key"] in members:
                raise ValueError("duplicate ExactJson member")
            members[item["key"]] = _adapter_exact(item["value"])
        return members
    raise ValueError("invalid ExactJson value")


def from_adapter(permission_set: adapter.PermissionSet) -> PermissionSetValue:
    permissions = []
    for item in permission_set["permissions"]:
        permissions.append({
            "status": item["status"],
            "reason": deepcopy(item["reason"]),
            "declaration": _adapter_exact(item["declaration"]),
            "unknown": {key: _adapter_exact(value) for key, value in item["unknown"].items()},
            "understood": deepcopy(item["understood"]),
        })
    return PermissionSetValue(permission_set["identity"], permission_set["marker_type"], tuple(permissions))


def _valid_nsid(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii() or len(value) > 317:
        return False
    parts = value.split(".")
    if len(parts) < 3 or len(".".join(parts[:-1])) > 253:
        return False
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", parts[0])) and all(
        len(part) <= 63 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", part)
        for part in parts[:-1]
    ) and len(parts[-1]) <= 63 and bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", parts[-1]))


def _service_audience(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        return False
    did, separator, fragment = value.partition("#")
    if not separator or not fragment or len(did) > 2048:
        return False
    if re.fullmatch(r"did:[a-z]+:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2}|:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})", did) is None:
        return False
    return re.fullmatch(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})+", fragment) is not None


def namespace_authority(set_nsid: str, resource_nsid: str) -> bool:
    if not _valid_nsid(set_nsid) or not _valid_nsid(resource_nsid):
        return False
    group = set_nsid.split(".")[:-1]
    resource = resource_nsid.split(".")
    return len(resource) > len(group) and resource[:len(group)] == group


class _AdmissionFailure(ValueError):
    def __init__(self, pointer: str, condition: str):
        self.failure = PermissionDocumentFailure(pointer, condition)
        super().__init__(pointer + ": " + condition)


def _child(pointer: str, key: str) -> str:
    return pointer + "/" + key.replace("~", "~0").replace("/", "~1")


def _required(value: dict, key: str, pointer: str) -> object:
    if key not in value:
        raise _AdmissionFailure(_child(pointer, key), "MissingAttribute")
    return value[key]


def _attribute(value: dict, key: str, pointer: str, expected: type, required: bool = False) -> object:
    if key not in value:
        return _required(value, key, pointer) if required else None
    result = value[key]
    if type(result) is not expected:
        raise _AdmissionFailure(_child(pointer, key), "AttributeType")
    return result


def _natural_attribute(value: dict, key: str, pointer: str) -> int | None:
    result = _attribute(value, key, pointer, int)
    if result is not None and result < 0:
        raise _AdmissionFailure(_child(pointer, key), "InvalidConstraintRange")
    return result


def _array_attribute(value: dict, key: str, pointer: str, expected: type = str, required: bool = False) -> list | None:
    result = _attribute(value, key, pointer, list, required)
    if result is not None:
        for index, item in enumerate(result):
            if type(item) is not expected:
                raise _AdmissionFailure(_child(_child(pointer, key), str(index)), "AttributeType")
    return result


def _unique(values: list, pointer: str) -> None:
    if len(set(values)) != len(values):
        raise _AdmissionFailure(pointer, "DuplicateName")


def _metadata(value: object, pointer: str) -> None:
    if not isinstance(value, dict):
        raise _AdmissionFailure(pointer, "AttributeType")
    for key, content in value.items():
        if key in ("description", "title", "detail"):
            _attribute(value, key, pointer, str)
        elif key in ("title:lang", "detail:lang"):
            translations = _attribute(value, key, pointer, dict)
            for language, text in translations.items():
                localized = _child(_child(pointer, key), language)
                if not isinstance(text, str):
                    raise _AdmissionFailure(localized, "AttributeType")
                if not adapter.recognize_format("language", language):
                    raise _AdmissionFailure(localized, "InvalidIdentity")


def _permission_grammar(value: object, pointer: str) -> None:
    _metadata(value, pointer)
    if _attribute(value, "type", pointer, str, True) != "permission":
        raise _AdmissionFailure(_child(pointer, "type"), "TypeContext")
    resource = _attribute(value, "resource", pointer, str, True)
    collections = _array_attribute(value, "collection", pointer)
    actions = _array_attribute(value, "action", pointer)
    methods = _array_attribute(value, "lxm", pointer)
    aud = _attribute(value, "aud", pointer, str)
    inherit = _attribute(value, "inheritAud", pointer, bool)
    _array_attribute(value, "accept", pointer)
    _array_attribute(value, "attr", pointer)
    if resource == "repo":
        if collections is None:
            raise _AdmissionFailure(_child(pointer, "collection"), "MissingAttribute")
        _unique(collections, _child(pointer, "collection"))
        if not collections or any(not _valid_nsid(name) for name in collections):
            raise _AdmissionFailure(_child(pointer, "collection"), "InvalidPermission")
        if actions is not None:
            _unique(actions, _child(pointer, "action"))
            if any(action not in ("create", "update", "delete") for action in actions):
                raise _AdmissionFailure(_child(pointer, "action"), "InvalidPermission")
    elif resource == "rpc":
        if methods is None:
            raise _AdmissionFailure(_child(pointer, "lxm"), "MissingAttribute")
        if not methods or any(not _valid_nsid(name) for name in methods):
            raise _AdmissionFailure(_child(pointer, "lxm"), "InvalidPermission")
        if aud is None and inherit is not True:
            raise _AdmissionFailure(_child(pointer, "aud"), "InvalidPermission")


_KINDS = frozenset((
    "boolean", "integer", "string", "bytes", "cid-link", "blob", "object", "params",
    "array", "ref", "union", "record", "unknown", "token", "query", "procedure",
    "subscription", "permission-set", "permission",
))
_PRIMARY_KINDS = frozenset(("query", "procedure", "subscription", "record", "permission-set"))
_FIELD_KINDS = frozenset(("boolean", "integer", "string", "bytes", "cid-link", "blob", "array", "ref", "union", "unknown"))

def _valid_mime_pattern(pattern: str) -> bool:
    if pattern in ("*", "*/*"):
        return True
    parts = pattern.split("/")
    token = r"[A-Za-z0-9!#$%&'+.\-^_`|~]+"
    return len(parts) == 2 and re.fullmatch(token, parts[0]) is not None and (
        parts[1] == "*" or re.fullmatch(token, parts[1]) is not None
    )



def _schema_grammar(value: object, pointer: str, context: str) -> None:
    if not isinstance(value, dict):
        raise _AdmissionFailure(pointer, "AttributeType")
    kind = _attribute(value, "type", pointer, str, True)
    if kind not in _KINDS:
        raise _AdmissionFailure(_child(pointer, "type"), "UnknownType")
    allowed = kind not in ("params", "permission", "unknown", "ref", "union") if context == "definition" else kind in _FIELD_KINDS
    if not allowed:
        raise _AdmissionFailure(_child(pointer, "type"), "TypeContext")
    _metadata(value, pointer)
    if kind in ("boolean", "integer", "string") and "const" in value and "default" in value:
        raise _AdmissionFailure(_child(pointer, "default"), "ExclusiveAttributes")
    if kind == "boolean":
        for key in ("const", "default"):
            _attribute(value, key, pointer, bool)
    if kind == "integer":
        minimum = _attribute(value, "minimum", pointer, int)
        maximum = _attribute(value, "maximum", pointer, int)
        if minimum is not None and maximum is not None and minimum > maximum:
            raise _AdmissionFailure(pointer, "InvalidConstraintRange")
        enumeration = _array_attribute(value, "enum", pointer, int)
        if enumeration is not None:
            _unique(enumeration, _child(pointer, "enum"))
        for key in ("const", "default"):
            _attribute(value, key, pointer, int)
            if key in value and (minimum is not None and value[key] < minimum or maximum is not None and value[key] > maximum or enumeration is not None and value[key] not in enumeration):
                raise _AdmissionFailure(_child(pointer, key), "InvalidDefault")
    if kind in ("string", "bytes", "array"):
        pairs = (("minLength", "maxLength"), ("minGraphemes", "maxGraphemes")) if kind == "string" else (("minLength", "maxLength"),)
        for low, high in pairs:
            minimum = _natural_attribute(value, low, pointer)
            maximum = _natural_attribute(value, high, pointer)
            if minimum is not None and maximum is not None and minimum > maximum:
                raise _AdmissionFailure(pointer, "InvalidConstraintRange")
    if kind == "string":
        format_name = _attribute(value, "format", pointer, str)
        enumeration = _array_attribute(value, "enum", pointer)
        if enumeration is not None:
            _unique(enumeration, _child(pointer, "enum"))
        _array_attribute(value, "knownValues", pointer)
        for key in ("const", "default"):
            _attribute(value, key, pointer, str)
            if key not in value:
                continue
            text = value[key]
            size = len(text.encode("utf-8"))
            if size < value.get("minLength", 0) or "maxLength" in value and size > value["maxLength"] or enumeration is not None and text not in enumeration:
                raise _AdmissionFailure(_child(pointer, key), "InvalidDefault")
            if format_name is not None and adapter.format_defined(format_name) and not adapter.recognize_format(format_name, text):
                raise _AdmissionFailure(_child(pointer, key), "InvalidDefault")
            count = adapter.grapheme_count(text)
            if count < value.get("minGraphemes", 0) or "maxGraphemes" in value and count > value["maxGraphemes"]:
                raise _AdmissionFailure(_child(pointer, key), "InvalidDefault")
    elif kind == "object":
        if "properties" not in value:
            raise _AdmissionFailure(_child(pointer, "properties"), "MissingRequiredAttribute")
        properties = _attribute(value, "properties", pointer, dict)
        required_names = _array_attribute(value, "required", pointer) or []
        nullable_names = _array_attribute(value, "nullable", pointer) or []
        for key, names in (("required", required_names), ("nullable", nullable_names)):
            _unique(names, _child(pointer, key))
            if any(name not in properties for name in names):
                raise _AdmissionFailure(_child(pointer, key), "PresenceName")
        for name, field in properties.items():
            _schema_grammar(field, _child(_child(pointer, "properties"), name), "field")
    elif kind == "array":
        _schema_grammar(_required(value, "items", pointer), _child(pointer, "items"), "field")
    elif kind == "ref":
        _attribute(value, "ref", pointer, str, True)
    elif kind == "union":
        refs = _array_attribute(value, "refs", pointer, required=True)
        _unique(refs, _child(pointer, "refs"))
        if _attribute(value, "closed", pointer, bool) is True and not refs:
            raise _AdmissionFailure(_child(pointer, "refs"), "EmptyClosedUnion")
    elif kind == "blob":
        _natural_attribute(value, "maxSize", pointer)
        accept = _array_attribute(value, "accept", pointer)
        if accept is not None and any(not _valid_mime_pattern(item) for item in accept):
            raise _AdmissionFailure(_child(pointer, "accept"), "InvalidConstraintRange")
    elif kind == "permission-set":
        permissions = _attribute(value, "permissions", pointer, list, True)
        for index, permission in enumerate(permissions):
            _permission_grammar(permission, _child(_child(pointer, "permissions"), str(index)))


def admit_permission_set_document(document: object, source_identity: str | None = None) -> PermissionDocument | PermissionDocumentFailure:
    try:
        if not isinstance(document, dict):
            raise _AdmissionFailure("", "AttributeType")
        if type(document.get("lexicon")) is not int or document["lexicon"] != 1:
            raise _AdmissionFailure("/lexicon", "LexiconVersion")
        identity = _attribute(document, "id", "", str, True)
        if source_identity is not None and identity != source_identity:
            raise _AdmissionFailure("/id", "SourceIdentity")
        if not _valid_nsid(identity):
            raise _AdmissionFailure("/id", "InvalidIdentity")
        _attribute(document, "revision", "", int)
        definitions = _attribute(document, "defs", "", dict, True)
        if not definitions:
            raise _AdmissionFailure("/defs", "EmptyDefinitions")
        _metadata(document, "")
        for name, definition in definitions.items():
            pointer = _child("/defs", name)
            if not name or "#" in name or "@" in name or any(char.isspace() for char in name):
                raise _AdmissionFailure(pointer, "InvalidIdentity")
            if not isinstance(definition, dict):
                raise _AdmissionFailure(pointer, "AttributeType")
            kind = _attribute(definition, "type", pointer, str, True)
            if kind not in _KINDS:
                raise _AdmissionFailure(_child(pointer, "type"), "UnknownType")
            if kind in _PRIMARY_KINDS and name != "main":
                raise _AdmissionFailure(pointer, "MainPlacement")
            if name == "main" and kind != "permission-set":
                raise _AdmissionFailure(_child(pointer, "type"), "TypeContext")
            _schema_grammar(definition, pointer, "definition")
        main = _required(definitions, "main", "/defs")
        return PermissionDocument(identity, tuple(deepcopy(main["permissions"])), deepcopy(document))
    except _AdmissionFailure as cause:
        return cause.failure


def _string_array(permission: dict, field: str) -> list[str]:
    values = permission.get(field)
    if not isinstance(values, list):
        raise ValueError(field + " must be an array")
    if not values and field != "action":
        raise ValueError(field + " must be nonempty")
    if any(not isinstance(value, str) for value in values):
        raise ValueError(field + " contains a non-string")
    return values


def _strings(permission: dict, field: str) -> list[str]:
    values = _string_array(permission, field)
    if len(set(values)) != len(values):
        raise ValueError(field + " contains a duplicate")
    return sorted(values)


def _names(permission: dict, field: str, domain: PermissionDomain) -> list[str]:
    values = _string_array(permission, field) if field == "lxm" else _strings(permission, field)
    if any(not _valid_nsid(value) and not (domain == PermissionDomain.Granular and value == "*") for value in values):
        raise ValueError(field + " requires NSIDs; a full wildcard is limited to granular permissions")
    return sorted(set(values)) if field == "lxm" else values


def interpret_permission(permission: object, context: IncludeContext = Unavailable(),
                         domain: PermissionDomain = PermissionDomain.PermissionSet) -> adapter.PermissionInterpretation:
    result: adapter.PermissionInterpretation = {
        "status": "ignored", "reason": {"reason": "invalid", "detail": "permission must be an object with type=permission"},
        "declaration": deepcopy(permission), "unknown": {}, "understood": None,
    }
    if domain == PermissionDomain.DeclaredData:
        result.update(status="declared-data", reason={"reason": "outside-grammar"})
        return result
    if not isinstance(permission, dict) or permission.get("type") != "permission":
        return result
    resource = permission.get("resource", "")
    if resource == "repo":
        known = {"type", "resource", "collection", "action", "description"}
    elif resource == "rpc":
        known = {"type", "resource", "lxm", "aud", "inheritAud", "description"}
    else:
        result.update(reason={"reason": "unsupported-resource", "detail": resource}, unknown=deepcopy(permission))
        return result
    result["unknown"] = {key: deepcopy(value) for key, value in permission.items() if key not in known}
    if result["unknown"]:
        result.update(status="pending", reason={"reason": "unknown-fields", "detail": sorted(result["unknown"])})
        return result
    try:
        if "description" in permission and not isinstance(permission["description"], str):
            raise ValueError("description must be string")
        if resource == "repo":
            collections = _names(permission, "collection", domain)
            actions = _strings(permission, "action") if "action" in permission else ["create", "update", "delete"]
            for action in actions:
                if action not in ("create", "update", "delete"):
                    raise ValueError("unknown repo action " + action)
            understood = {"resource": "repo", "collections": collections, "actions": actions}
        else:
            methods = _names(permission, "lxm", domain)
            inherit = permission.get("inheritAud", False)
            if type(inherit) is not bool:
                raise ValueError("inheritAud must be boolean")
            if domain == PermissionDomain.Granular and "inheritAud" in permission:
                raise ValueError("inheritAud belongs to permission sets")
            if inherit:
                if "aud" in permission:
                    raise ValueError("aud and inheritAud=true coexist")
                if isinstance(context, Resolved):
                    if context.audience is None:
                        raise ValueError("include has no audience to inherit")
                    if context.audience != "*" and not _service_audience(context.audience):
                        raise ValueError("include audience must be a DID service reference")
                audience = {"kind": "inherit"}
            elif permission.get("aud") == "*":
                audience = {"kind": "any"}
            elif domain == PermissionDomain.Granular and _service_audience(permission.get("aud")):
                audience = {"kind": "service", "value": permission["aud"]}
            else:
                raise ValueError("rpc audience must be wildcard in a set or DID service reference in a granular permission")
            if "*" in methods and audience["kind"] == "any":
                raise ValueError("lxm and aud cannot both be wildcard")
            understood = {"resource": "rpc", "methods": methods, "audience": audience}
    except ValueError as cause:
        result["reason"] = {"reason": "invalid", "detail": str(cause)}
        return result
    result.update(status="understood", reason={"reason": "known-resource"}, understood=understood)
    return result


def authorize_permission(set_nsid: str, permission: object, request: PermissionRequest,
                         context: IncludeContext = Unavailable()) -> Authorization:
    interpretation = interpret_permission(permission, context)
    if interpretation["status"] != "understood":
        return Authorization.Denied
    understood = interpretation["understood"]
    if isinstance(request, RepoRequest) and understood["resource"] == "repo":
        return Authorization.Allowed if namespace_authority(set_nsid, request.collection) and request.collection in understood["collections"] and request.action in understood["actions"] else Authorization.Denied
    if isinstance(request, RpcRequest) and understood["resource"] == "rpc":
        if not namespace_authority(set_nsid, request.lxm) or request.lxm not in understood["methods"] or not _service_audience(request.aud):
            return Authorization.Denied
        audience = understood["audience"]
        if audience["kind"] == "any":
            return Authorization.Allowed
        if audience["kind"] == "service":
            return Authorization.Allowed if audience["value"] == request.aud else Authorization.Denied
        if isinstance(context, Unavailable):
            return Authorization.Unresolved
        return Authorization.Allowed if context.audience in ("*", request.aud) else Authorization.Denied
    return Authorization.Denied


def authorize_permission_set(permission_set: adapter.PermissionSet | PermissionSetValue | PermissionDocument, request: PermissionRequest,
                             context: IncludeContext = Unavailable()) -> Authorization:
    if isinstance(permission_set, PermissionDocument):
        identity, permissions = permission_set.identity, permission_set.permissions
    else:
        value = permission_set if isinstance(permission_set, PermissionSetValue) else from_adapter(permission_set)
        identity = value.identity
        permissions = tuple(item["declaration"] for item in value.permissions if item["status"] == "understood")
    unresolved = False
    for permission in permissions:
        authorization = authorize_permission(identity, permission, request, context)
        if authorization == Authorization.Allowed:
            return Authorization.Allowed
        unresolved |= authorization == Authorization.Unresolved
    return Authorization.Unresolved if unresolved else Authorization.Denied
