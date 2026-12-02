from copy import deepcopy

import pytest
from necoherence.signature_values import DecimalLiteral, decode_wire_json, encode_wire_json

from neco_atproto import (
    Authorization, PermissionDocument, PermissionDocumentFailure, PermissionDomain,
    RepoAction, RepoRequest, Resolved, RpcRequest, Unavailable, adapter,
    admit_permission_set_document, authorize_permission, authorize_permission_set,
    interpret_permission, namespace_authority,
)


_SET = "app.example.group.auth"
_AUD = "did:web:api.example.com#service"
_OTHER_AUD = "did:web:other.example.com#service"
_COLLECTION = "app.example.group.record"
_METHOD = "app.example.group.method"


def _repo(collection=_COLLECTION, **fields):
    return {"type": "permission", "resource": "repo", "collection": [collection], **fields}


def _rpc(method=_METHOD, **fields):
    return {"type": "permission", "resource": "rpc", "lxm": [method], **fields}


def _document(permissions):
    return {"lexicon": 1, "id": _SET, "defs": {"main": {"type": "permission-set", "permissions": permissions}}}


def _exact_wire(value):
    if value is None:
        return {"kind": "null"}
    if type(value) is bool:
        return {"kind": "boolean", "value": value}
    if type(value) is int:
        return {"kind": "integer", "value": str(value)}
    if isinstance(value, DecimalLiteral):
        return {"kind": "decimal", "value": value.spelling}
    if isinstance(value, str):
        return {"kind": "string", "value": value}
    if isinstance(value, list):
        return {"kind": "array", "value": [_exact_wire(item) for item in value]}
    return {"kind": "object", "value": [{"key": key, "value": _exact_wire(item)} for key, item in value.items()]}


def _adapter_interpretation(value, domain=PermissionDomain.PermissionSet):
    interpretation = interpret_permission(value, domain=domain)
    interpretation["declaration"] = _exact_wire(interpretation["declaration"])
    interpretation["unknown"] = {key: _exact_wire(item) for key, item in interpretation["unknown"].items()}
    return interpretation


def _generated_set(permissions):
    return adapter.PermissionSet(identity=_SET, marker_type="", permissions=[_adapter_interpretation(value) for value in permissions])


@pytest.mark.parametrize("resource,allowed", [
    (_COLLECTION, True), ("app.example.group.child.record", True),
    ("app.example.record", False), ("app.example.sibling.record", False),
    ("app.example.grouping.record", False), ("app.example.group", False),
])
def test_namespace_authority_uses_segments_for_repo_and_rpc(resource, allowed):
    expected = Authorization.Allowed if allowed else Authorization.Denied
    assert namespace_authority(_SET, resource) is allowed
    assert authorize_permission(_SET, _repo(resource), RepoRequest(resource, RepoAction.Create)) == expected
    assert authorize_permission(_SET, _rpc(resource, aud="*"), RpcRequest(resource, _AUD)) == expected


@pytest.mark.parametrize("identity", ["", "app.example", "app.example.*", "app..example.record", "app.example.bad-name", "é.example.record", "1app.example.record"])
def test_invalid_nsid_has_no_namespace_authority(identity):
    assert namespace_authority(identity, _COLLECTION) is False
    assert namespace_authority(_SET, identity) is False


@pytest.mark.parametrize("action", list(RepoAction))
def test_omitted_repo_actions_cover_create_update_delete(action):
    permission = _repo()
    assert interpret_permission(permission)["understood"]["actions"] == ["create", "update", "delete"]
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, action)) == Authorization.Allowed


def test_explicit_repo_actions_attenuate_and_empty_actions_grant_nothing():
    permission = _repo(action=["update"])
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Update)) == Authorization.Allowed
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Delete)) == Authorization.Denied
    assert interpret_permission(_repo(action=[]))["status"] == "understood"
    assert authorize_permission(_SET, _repo(action=[]), RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied


@pytest.mark.parametrize("context,expected,status", [
    (Unavailable(), Authorization.Unresolved, "understood"),
    (Resolved(), Authorization.Denied, "ignored"),
    (Resolved(_AUD), Authorization.Allowed, "understood"),
    (Resolved("*"), Authorization.Allowed, "understood"),
    (Resolved(_OTHER_AUD), Authorization.Denied, "understood"),
    (Resolved("invalid"), Authorization.Denied, "ignored"),
])
def test_inherited_audience_distinguishes_unavailable_from_resolved_absence(context, expected, status):
    permission = _rpc(inheritAud=True)
    assert interpret_permission(permission, context)["status"] == status
    assert authorize_permission(_SET, permission, RpcRequest(_METHOD, _AUD), context) == expected


def test_rpc_wildcard_audience_and_inheritance_attenuation():
    permission = _rpc(aud="*")
    assert authorize_permission(_SET, permission, RpcRequest(_METHOD, _AUD)) == Authorization.Allowed
    assert authorize_permission(_SET, permission, RpcRequest(_METHOD, "did:web:api.example.com")) == Authorization.Denied
    assert authorize_permission(_SET, permission, RpcRequest("app.example.group.other", _AUD)) == Authorization.Denied
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied
    assert authorize_permission(_SET, _rpc(inheritAud=True), RpcRequest("app.example.sibling.method", _AUD)) == Authorization.Denied


@pytest.mark.parametrize("permission", [
    _rpc(aud="*", inheritAud=True), _rpc(aud=_AUD), _rpc(), _rpc(inheritAud="true"),
    _rpc("*", aud="*"), _repo("*"), _repo(action=["read"]),
    _repo(action=["create", "create"]), _repo(collection=[]),
    {"resource": "repo", "collection": [_COLLECTION]},
])
def test_invalid_auth_permission_is_ignored(permission):
    interpretation = interpret_permission(permission)
    assert interpretation["status"] == "ignored"
    assert interpretation["reason"]["reason"] == "invalid"
    assert interpretation["declaration"] == permission
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied


def test_unknown_fields_keep_exact_json_and_pending_reason():
    permission = decode_wire_json('{"type":"permission","resource":"repo","collection":["app.example.group.record"],"future":{"n":123456789012345678901234567890,"decimal":1.2300,"list":[null,true]}}')
    interpretation = interpret_permission(permission)
    assert interpretation["status"] == "pending"
    assert interpretation["reason"] == {"reason": "unknown-fields", "detail": ["future"]}
    assert encode_wire_json(interpretation["unknown"]["future"]) == '{"decimal":1.23,"list":[null,true],"n":123456789012345678901234567890}'
    assert interpretation["declaration"] == permission
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied


def test_unsupported_resource_and_declared_data_preserve_declaration():
    permission = {"type": "permission", "resource": "blob", "accept": ["image/*"], "future": [None]}
    interpretation = interpret_permission(permission)
    assert interpretation["status"] == "ignored"
    assert interpretation["reason"] == {"reason": "unsupported-resource", "detail": "blob"}
    assert interpretation["unknown"] == permission
    declared = interpret_permission(permission, domain=PermissionDomain.DeclaredData)
    assert declared["status"] == "declared-data"
    assert declared["reason"] == {"reason": "outside-grammar"}
    assert declared["declaration"] == permission


def test_full_wildcards_belong_to_granular_permissions():
    assert interpret_permission(_repo("*"), domain=PermissionDomain.Granular)["status"] == "understood"
    assert interpret_permission(_rpc("*", aud=_AUD), domain=PermissionDomain.Granular)["status"] == "understood"
    assert interpret_permission(_rpc("*", aud="*"), domain=PermissionDomain.Granular)["status"] == "ignored"
    assert interpret_permission(_rpc(inheritAud=True), Resolved(_AUD), PermissionDomain.Granular)["status"] == "ignored"


def test_document_admission_is_independent_of_invalid_individual_interpretation():
    permission = _rpc(aud="*", inheritAud=True)
    document = _document([permission, _repo()])
    document["future"] = {"x": [None]}
    admitted = admit_permission_set_document(document, _SET)
    assert isinstance(admitted, PermissionDocument)
    assert admitted.declaration == document
    assert interpret_permission(admitted.permissions[0])["status"] == "ignored"
    assert authorize_permission_set(admitted, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Allowed
    resolved_none = admit_permission_set_document(_document([_rpc(inheritAud=True)]))
    assert isinstance(resolved_none, PermissionDocument)
    assert authorize_permission_set(resolved_none, RpcRequest(_METHOD, _AUD), Resolved()) == Authorization.Denied


@pytest.mark.parametrize("change,pointer", [
    (lambda doc: doc.pop("lexicon"), "/lexicon"),
    (lambda doc: doc.update(lexicon=True), "/lexicon"),
    (lambda doc: doc.update(id="invalid"), "/id"),
    (lambda doc: doc.update(defs={}), "/defs"),
    (lambda doc: doc["defs"]["main"].pop("permissions"), "/defs/main/permissions"),
    (lambda doc: doc["defs"]["main"].update(permissions={}), "/defs/main/permissions"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].update(collection=["*"]), "/defs/main/permissions/0/collection"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].update(action=["read"]), "/defs/main/permissions/0/action"),
])
def test_document_grammar_failure_reports_pointer(change, pointer):
    document = _document([_repo()])
    change(document)
    failure = admit_permission_set_document(document)
    assert isinstance(failure, PermissionDocumentFailure)
    assert failure.pointer == pointer
    assert failure.condition


def test_document_source_identity_mismatch_is_typed_failure():
    assert admit_permission_set_document(_document([]), "app.example.other.auth") == PermissionDocumentFailure("/id", "SourceIdentity")


def test_generated_permission_set_union_skips_ignored_pending_and_evaluates_remaining():
    permissions = [_rpc(aud="*", inheritAud=True), _repo(future=True),
                   {"type": "permission", "resource": "blob", "accept": ["*/*"]}, _repo(action=["update"]), _repo(action=["delete"])]
    before = deepcopy(permissions)
    value = _generated_set(permissions)
    assert authorize_permission_set(value, RepoRequest(_COLLECTION, RepoAction.Update)) == Authorization.Allowed
    assert authorize_permission_set(value, RepoRequest(_COLLECTION, RepoAction.Delete)) == Authorization.Allowed
    assert authorize_permission_set(value, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied
    assert permissions == before
    assert authorize_permission_set(_generated_set([]), RepoRequest(_COLLECTION, RepoAction.Update)) == Authorization.Denied


def test_set_union_allowed_takes_precedence_over_unresolved():
    request = RpcRequest(_METHOD, _AUD)
    unresolved = _generated_set([_rpc(inheritAud=True), _repo()])
    assert authorize_permission_set(unresolved, request) == Authorization.Unresolved
    for permissions in ([_rpc(inheritAud=True), _rpc(aud="*")], [_rpc(aud="*"), _rpc(inheritAud=True)]):
        assert authorize_permission_set(_generated_set(permissions), request) == Authorization.Allowed


def test_declared_data_keeps_its_generated_interpretation_status():
    declaration = _repo()
    interpretation = _adapter_interpretation(declaration, domain=PermissionDomain.DeclaredData)
    permission_set = adapter.PermissionSet(identity=_SET, marker_type="", permissions=[interpretation])
    assert authorize_permission_set(permission_set, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Denied


@pytest.mark.parametrize("audience_fields,context", [
    ({"aud": "*"}, Unavailable()),
    ({"inheritAud": True}, Resolved(_AUD)),
])
def test_repeated_rpc_methods_are_understood_and_authorized_as_a_set(audience_fields, context):
    permission = _rpc(lxm=[_METHOD, "app.example.group.other", _METHOD], **audience_fields)
    before = deepcopy(permission)
    interpretation = interpret_permission(permission, context)
    assert interpretation["status"] == "understood"
    assert interpretation["understood"]["methods"] == sorted({_METHOD, "app.example.group.other"})
    assert interpretation["declaration"]["lxm"] == [_METHOD, "app.example.group.other", _METHOD]
    assert encode_wire_json(interpretation["declaration"]) == encode_wire_json(before)
    assert authorize_permission(_SET, permission, RpcRequest(_METHOD, _AUD), context) == Authorization.Allowed
    admitted = admit_permission_set_document(_document([permission]))
    assert isinstance(admitted, PermissionDocument)
    assert admitted.permissions[0]["lxm"] == before["lxm"]
    assert authorize_permission_set(admitted, RpcRequest(_METHOD, _AUD), context) == Authorization.Allowed
    assert authorize_permission_set(_generated_set([permission]), RpcRequest(_METHOD, _AUD), context) == Authorization.Allowed
    assert permission == before


@pytest.mark.parametrize("field,values", [
    ("collection", [_COLLECTION, _COLLECTION]),
    ("action", ["update", "update"]),
])
def test_repeated_repo_collections_and_actions_are_rejected(field, values):
    permission = _repo()
    permission[field] = values
    interpretation = interpret_permission(permission)
    assert interpretation["status"] == "ignored"
    assert interpretation["reason"] == {"reason": "invalid", "detail": field + " contains a duplicate"}
    assert interpretation["declaration"][field] == values
    assert authorize_permission(_SET, permission, RepoRequest(_COLLECTION, RepoAction.Update)) == Authorization.Denied
    assert admit_permission_set_document(_document([permission])) == PermissionDocumentFailure(
        "/defs/main/permissions/0/" + field, "DuplicateName"
    )


@pytest.mark.parametrize("methods,audience,domain,status", [
    (["*", "*"], _AUD, PermissionDomain.Granular, "understood"),
    (["*", "*"], "*", PermissionDomain.Granular, "ignored"),
    (["*", "*"], "*", PermissionDomain.PermissionSet, "ignored"),
    (["app.example.group.*", "app.example.group.*"], _AUD, PermissionDomain.Granular, "ignored"),
    ([_METHOD, _METHOD], "*", PermissionDomain.PermissionSet, "understood"),
])
def test_repeated_rpc_methods_preserve_wildcard_rules(methods, audience, domain, status):
    permission = _rpc(lxm=methods, aud=audience)
    interpretation = interpret_permission(permission, domain=domain)
    assert interpretation["status"] == status
    assert interpretation["declaration"]["lxm"] == methods
    if status == "understood":
        assert interpretation["understood"]["methods"] == sorted(set(methods))
