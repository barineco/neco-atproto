from copy import deepcopy
from pathlib import Path

import pytest
from necoherence.signature_values import decode_wire_json, encode_wire_json

from neco_atproto import (
    Authorization, PermissionDocument, PermissionDocumentFailure, PermissionDomain,
    RepoAction, RepoRequest, Resolved, RpcRequest, adapter, admit_permission_set_document,
    authorize_permission, authorize_permission_set, interpret_permission, permission,
)
from test_permission import (
    _AUD, _COLLECTION, _METHOD, _SET, _adapter_interpretation, _document, _exact_wire,
    _generated_set, _repo, _rpc,
)


def test_adapter_exact_permission_set_authorizes_create_posts():
    source = decode_wire_json(
        '{"lexicon":1,"id":"app.example.authCreatePosts","defs":{"main":{"type":"permission-set",'
        '"title":"Create Posts","permissions":['
        '{"type":"permission","resource":"rpc","inheritAud":true,"lxm":["app.example.video.uploadVideo"]},'
        '{"type":"permission","resource":"repo","action":["create"],'
        '"collection":["app.example.feed.post","app.example.feed.postgate","app.example.feed.threadgate"]}'
        ']}}}'
    )
    generated = adapter.PermissionSet(
        identity=source["id"], marker_type=source["id"] + "@/defs/main",
        permissions=[_adapter_interpretation(value) for value in source["defs"]["main"]["permissions"]],
    )
    value = permission.from_adapter(generated)
    assert value.identity == "app.example.authCreatePosts"
    assert value.permissions[1]["declaration"] == source["defs"]["main"]["permissions"][1]
    for collection in ("app.example.feed.post", "app.example.feed.postgate", "app.example.feed.threadgate"):
        request = RepoRequest(collection, RepoAction.Create)
        assert authorize_permission_set(generated, request) == Authorization.Allowed
        assert authorize_permission_set(value, request) == Authorization.Allowed
        assert authorize_permission_set(value, RepoRequest(collection, RepoAction.Update)) == Authorization.Denied


def test_from_adapter_preserves_exact_integer_decimal_order_unknown_and_interpretation():
    native = decode_wire_json('{"type":"permission","resource":"repo","collection":["app.example.group.record"],"future":{"z":1234567890123456789012345678901234567890,"decimal":1.2300e+5,"a":[null,true,"value"]}}')
    generated = _generated_set([native, _repo(action=["create"])])
    before = deepcopy(generated)
    value = permission.from_adapter(generated)
    pending = value.permissions[0]
    assert pending["status"] == "pending"
    assert pending["reason"] == {"reason": "unknown-fields", "detail": ["future"]}
    assert list(pending["unknown"]["future"]) == ["z", "decimal", "a"]
    assert encode_wire_json(pending["declaration"]) == encode_wire_json(native)
    assert encode_wire_json(pending["unknown"]["future"]) == encode_wire_json(native["future"])
    assert authorize_permission_set(value, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Allowed
    assert generated == before


@pytest.mark.parametrize("declaration,permission_request", [
    (_repo(description="Create records."), RepoRequest(_COLLECTION, RepoAction.Create)),
    (_rpc(aud="*", description="Call the service."), RpcRequest(_METHOD, _AUD)),
])
def test_permission_description_is_explanatory_and_preserved(declaration, permission_request):
    interpretation = interpret_permission(declaration)
    assert interpretation["status"] == "understood"
    assert interpretation["unknown"] == {}
    assert interpretation["declaration"]["description"] == declaration["description"]
    assert authorize_permission(_SET, declaration, permission_request) == Authorization.Allowed
    assert authorize_permission_set(_generated_set([declaration]), permission_request) == Authorization.Allowed
    assert isinstance(admit_permission_set_document(_document([declaration])), PermissionDocument)


@pytest.mark.parametrize("audience,allowed", [
    ("did:web:api.example.com#service", True),
    ("did:plc:ewvi7nxzyoun6zhxrhs64oiz#atproto_pds", True),
    ("did:method:val:two#service", True),
    ("did:m:v#svc_appview", True),
    ("did:method::::val#service", True),
    ("did:method:-:_:.#service", True),
    ("did:web:api%3A3000.example.com#service", True),
    ("did:method:invalid%ZZinside#service", False),
    ("did:web:api.example.com#service/part?key=value", True),
    ("did:web:api.example.com#svc%20encoded", True),
    ("did:method:encoded%20#svc%20", True),
    ("did:METHOD:val#service", False),
    ("did:m123:val#service", False),
    ("did:12:val#service", False),
    ("DID:method:val#service", False),
    ("did:method:#service", False),
    ("did:method:val/two#service", False),
    ("did:method:val?two#service", False),
    ("did:method:val:#service", False),
    ("did:method:val%#service", False),
    ("did:web:é.example.com#service", False),
    ("did:web:api.example.com#", False),
    ("did:web:api.example.com#service#other", False),
    ("did:web:api.example.com#service[bad]", False),
    ("did:web:api.example.com#service%GG", False),
    ("did:web:api.example.com#service%", False),
    ("did:web:api.example.com#service space", False),
    ("did:web:api.example.com#service\n", False),
    ("did:m:" + "a" * 2042 + "#service", True),
    ("did:m:" + "a" * 2043 + "#service", False),
])
def test_service_audience_requires_generic_did_and_uri_fragment_grammar(audience, allowed):
    expected = Authorization.Allowed if allowed else Authorization.Denied
    request = RpcRequest(_METHOD, audience)
    assert authorize_permission(_SET, _rpc(aud="*"), request) == expected
    assert authorize_permission(_SET, _rpc(inheritAud=True), request, Resolved(audience)) == expected
    interpretation = interpret_permission(_rpc(aud=audience), domain=PermissionDomain.Granular)
    assert interpretation["status"] == ("understood" if allowed else "ignored")


@pytest.mark.parametrize("owner", ["document", "main", "permission"])
@pytest.mark.parametrize("field", ["description", "title", "detail"])
@pytest.mark.parametrize("content", [None, 17, [], {}])
def test_metadata_requires_string_at_every_owner(owner, field, content):
    document = _document([_repo()])
    target = document if owner == "document" else document["defs"]["main"] if owner == "main" else document["defs"]["main"]["permissions"][0]
    target[field] = content
    pointer = "" if owner == "document" else "/defs/main" if owner == "main" else "/defs/main/permissions/0"
    assert admit_permission_set_document(document) == PermissionDocumentFailure(pointer + "/" + field, "AttributeType")


@pytest.mark.parametrize("language", ["en", "ja", "en-US", "zh-Hant-TW", "de-CH-1901", "en-u-ca-gregory", "x-private", "i-klingon", "sgn-BE-FR"])
def test_localized_metadata_accepts_language_tags(language):
    document = _document([])
    document["defs"]["main"]["title:lang"] = {language: "Localized"}
    document["defs"]["main"]["detail:lang"] = {language: "Detail"}
    admitted = admit_permission_set_document(document)
    assert isinstance(admitted, PermissionDocument)
    assert admitted.declaration == document


@pytest.mark.parametrize("language", ["", "e", "english-", "en_US", "en--US", "en-abcdefghi", "en-a", "en-a-abc-a-def", "en-1901-1901", "é", "a/b", "a~b"])
def test_localized_metadata_reports_invalid_language_pointer(language):
    document = _document([])
    document["defs"]["main"]["title:lang"] = {language: "Localized"}
    escaped = language.replace("~", "~0").replace("/", "~1")
    assert admit_permission_set_document(document) == PermissionDocumentFailure("/defs/main/title:lang/" + escaped, "InvalidIdentity")


@pytest.mark.parametrize("field", ["title:lang", "detail:lang"])
def test_localized_metadata_requires_object_and_string_values(field):
    document = _document([])
    document[field] = []
    assert admit_permission_set_document(document) == PermissionDocumentFailure("/" + field, "AttributeType")
    document[field] = {"en": 1}
    assert admit_permission_set_document(document) == PermissionDocumentFailure("/" + field + "/en", "AttributeType")


@pytest.mark.parametrize("kind", ["query", "procedure", "subscription", "record", "permission-set"])
def test_named_primary_definition_reports_main_placement(kind):
    document = _document([])
    document["defs"]["extra"] = {"type": kind}
    assert admit_permission_set_document(document) == PermissionDocumentFailure("/defs/extra", "MainPlacement")


@pytest.mark.parametrize("name", ["", "name#part", "name@part", "two words", "two\twords"])
def test_definition_name_reports_invalid_identity(name):
    document = _document([])
    document["defs"][name] = {"type": "token"}
    assert admit_permission_set_document(document) == PermissionDocumentFailure("/defs/" + name, "InvalidIdentity")


@pytest.mark.parametrize("change,pointer,condition", [
    (lambda doc: doc.pop("id"), "/id", "MissingAttribute"),
    (lambda doc: doc.update(id=17), "/id", "AttributeType"),
    (lambda doc: doc.update(id="invalid"), "/id", "InvalidIdentity"),
    (lambda doc: doc.update(revision="1"), "/revision", "AttributeType"),
    (lambda doc: doc.update(revision=True), "/revision", "AttributeType"),
    (lambda doc: doc.pop("defs"), "/defs", "MissingAttribute"),
    (lambda doc: doc.update(defs={}), "/defs", "EmptyDefinitions"),
    (lambda doc: doc["defs"]["main"].pop("type"), "/defs/main/type", "MissingAttribute"),
    (lambda doc: doc["defs"]["main"].update(type="future"), "/defs/main/type", "UnknownType"),
    (lambda doc: doc["defs"]["main"].pop("permissions"), "/defs/main/permissions", "MissingAttribute"),
    (lambda doc: doc["defs"]["main"].update(permissions=None), "/defs/main/permissions", "AttributeType"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].pop("type"), "/defs/main/permissions/0/type", "MissingAttribute"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].update(collection=[17]), "/defs/main/permissions/0/collection/0", "AttributeType"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].update(attr=[None]), "/defs/main/permissions/0/attr/0", "AttributeType"),
    (lambda doc: doc["defs"]["main"]["permissions"][0].update(inheritAud=None), "/defs/main/permissions/0/inheritAud", "AttributeType"),
    (lambda doc: doc["defs"].update(named={"type": "object"}), "/defs/named/properties", "MissingRequiredAttribute"),
    (lambda doc: doc["defs"].update(named={"type": "params", "properties": {}}), "/defs/named/type", "TypeContext"),
])
def test_document_failures_match_adapter_pointer_and_condition(change, pointer, condition):
    document = _document([_repo()])
    change(document)
    assert admit_permission_set_document(document) == PermissionDocumentFailure(pointer, condition)


def test_valid_named_values_and_metadata_survive_admission():
    document = _document([_repo(description="Create."), _rpc(lxm=[_METHOD, _METHOD], inheritAud=True)])
    document.update(description="Document", title="Title", detail="Detail", revision=1)
    document["defs"]["main"].update(description="Main", title="Title", detail="Detail", **{"title:lang": {"ja": "題"}})
    document["defs"].update(token={"type": "token"}, optional={"type": "string", "description": "Name"})
    admitted = admit_permission_set_document(document)
    assert isinstance(admitted, PermissionDocument)
    assert admitted.declaration == document
    assert authorize_permission_set(admitted, RepoRequest(_COLLECTION, RepoAction.Create)) == Authorization.Allowed


def test_adapter_exact_member_duplicates_are_typed_exception():
    generated = _generated_set([_repo()])
    generated["permissions"][0]["declaration"]["value"].append({"key": "type", "value": {"kind": "string", "value": "permission"}})
    with pytest.raises(ValueError, match="duplicate ExactJson member"):
        permission.from_adapter(generated)


@pytest.mark.parametrize("audience", [_AUD, "arbitrary audience", "", "did:METHOD:value#service"])
def test_fixed_rpc_audience_is_admitted_and_held_exactly_but_ignored_for_authorization(audience):
    declaration = _rpc(aud=audience)
    document = _document([declaration])
    admitted = admit_permission_set_document(document)
    assert isinstance(admitted, PermissionDocument)
    assert encode_wire_json(admitted.declaration) == encode_wire_json(document)
    assert admitted.permissions[0]["aud"] == audience
    interpreted = interpret_permission(admitted.permissions[0])
    assert interpreted["status"] == "ignored"
    assert interpreted["reason"]["reason"] == "invalid"
    assert interpreted["declaration"] == declaration
    assert authorize_permission_set(admitted, RpcRequest(_METHOD, _AUD)) == Authorization.Denied
    generated = _generated_set([declaration])
    assert permission.from_adapter(generated).permissions[0]["declaration"]["aud"] == audience
    assert authorize_permission_set(generated, RpcRequest(_METHOD, _AUD)) == Authorization.Denied


@pytest.mark.parametrize("audience", [None, 17, True, [], {}])
def test_nonstring_rpc_audience_is_rejected_by_document_admission(audience):
    assert admit_permission_set_document(_document([_rpc(aud=audience)])) == PermissionDocumentFailure(
        "/defs/main/permissions/0/aud", "AttributeType"
    )
