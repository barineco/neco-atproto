from __future__ import annotations

import base64
import json
from .public_operations import descriptors, origins, gleam_quote


def sample_values(signature: dict) -> dict[str, object]:
    shapes = {node['id']: node['shape'] for node in signature['nodes']}
    cid = 'b' + base64.b32encode(bytes([1, 113, 18, 32]) + bytes(32)).decode().lower().rstrip('=')
    did = 'did:plc:abcdefghijklmnopqrstuvwx'
    blob_cid = 'b' + base64.b32encode(bytes([1, 85, 18, 32]) + bytes(32)).decode().lower().rstrip('=')
    formats = {'cid': cid, 'did': did, 'handle': 'example.com', 'at-identifier': did,
        'at-uri': 'at://' + did + '/com.example.value/a', 'uri': 'https://example.com/',
        'datetime': '2026-10-05T00:00:00.000Z', 'nsid': 'com.example.value',
        'record-key': 'a', 'tid': '2222222222222', 'language': 'en'}
    def sample(identity: str, active: frozenset[str]) -> object:
        shape = shapes[identity]
        kind, value = shape['tag'], shape.get('value', shape.get('fields', {}))
        if kind in ('Boolean', 'Integer', 'String'):
            if value.get('const_value') is not None:
                result = value['const_value']
            elif value.get('enum_values'):
                result = value['enum_values'][0]
            elif kind == 'Boolean':
                result = False
            elif kind == 'Integer':
                result = max(int(value['minimum']) if value['minimum'] is not None else 0, -(2**53 - 1))
                if value['maximum'] is not None:
                    result = min(result, int(value['maximum']))
            else:
                result = formats.get(value['format'], 'a' * max(int(value['min_length'] or 0), int(value['min_graphemes'] or 0)))
            return int(result) if kind == 'Integer' else result
        if kind in ('Bytes', 'RawBody'):
            length = int(value.get('minimum') or 0)
            return {'$bytes': base64.b64encode(bytes(length)).decode().rstrip('=')}
        if kind == 'CidLink':
            return {'$link': cid}
        if kind == 'Blob':
            accept = value.get('accept') or ['image/png']
            return {'$type': 'blob', 'ref': {'$link': blob_cid}, 'mimeType': accept[0].replace('*', 'png'), 'size': 1}
        if kind == 'Unknown':
            return {'example': True}
        if kind in ('Unit', 'Opaque'):
            return None
        if identity in active:
            raise ValueError('required recursive value: ' + identity)
        active = active | {identity}
        if kind == 'Alias':
            return sample(value['target'], active)
        if kind == 'Array':
            return [sample(value['item'], active) for _ in range(int(value['min_length'] or 0))]
        if kind == 'Product':
            return {field['wire_name']: None if field['slot']['nullable'] else sample(field['slot']['type_id'], active) for field in value['fields'] if field['slot']['required']}
        if kind == 'Record':
            result = sample(value['payload'], active)
            result['$type'] = value['wire_tag']
            return result
        if kind == 'TaggedUnion':
            for branch in value['branches']:
                try:
                    result = sample(branch['target'], active)
                    result['$type'] = branch['wire_tag']
                    return result
                except ValueError:
                    pass
            if not value['closed']:
                return {'$type': 'com.example.unrecognized'}
            raise ValueError('finite union example: ' + identity)
        raise ValueError(kind)
    return {identity: sample(identity, frozenset()) for identity in shapes}


def public_cases(signature: dict, adapter: dict, lexicon) -> list[dict]:
    descriptor_table, origin_table = descriptors(signature), origins(signature)
    samples = sample_values(signature)
    params = {item['params'] for item in adapter['operations'] + adapter['subscriptions']}
    markers = {item['marker_type'] for item in adapter['permission_sets']}
    shapes = {node['id']: node['shape'] for node in signature['nodes']}
    def has_defaults(identity: str, seen: frozenset[str]) -> bool:
        if identity in seen:
            return False
        shape = shapes[identity]
        if shape['tag'] in ('Boolean', 'Integer', 'String'):
            return shape['value']['default_value'] is not None
        if shape['tag'] == 'Alias':
            return has_defaults(shape['fields']['target'], seen | {identity})
        if shape['tag'] == 'Product':
            return any(has_defaults(field['slot']['type_id'], seen | {identity}) for field in shape['value']['fields'])
        if shape['tag'] == 'Array':
            return has_defaults(shape['value']['item'], seen | {identity})
        if shape['tag'] == 'Record':
            return has_defaults(shape['value']['payload'], seen | {identity})
        if shape['tag'] == 'TaggedUnion':
            return any(has_defaults(branch['target'], seen | {identity}) for branch in shape['value']['branches'])
        return False
    cases = []
    for identity, value in samples.items():
        wire = json.dumps(value, ensure_ascii=False, separators=(',', ':'))
        noncodec = identity in markers
        if noncodec:
            normal = defaulted = value
        else:
            decode, encode, _, defaults = lexicon.CODECS[identity]
            normal = encode(decode(value))
            defaulted = encode(defaults(value))
        cases.append({'type_id': identity, 'descriptor': descriptor_table[identity], 'origins': origin_table[identity],
            'non_codec': noncodec, 'params': identity in params, 'has_defaults': has_defaults(identity, frozenset()),
            'normal_wire': wire, 'normal_expected': normal, 'default_expected': defaulted})
    return cases


def python_check(api, signature: dict, adapter: dict) -> tuple[list[dict], dict]:
    cases = public_cases(signature, adapter, api.lexicon)
    for case in cases:
        descriptor = api.type_descriptor(case['type_id'])
        expected = case['descriptor']
        assert descriptor.type_id == expected['type_id'] and descriptor.kind == expected['kind']
        assert descriptor.field_names == tuple(expected['field_names']) and descriptor.wire_tags == tuple(expected['wire_tags'])
        assert descriptor.encoding == expected['encoding']
        assert list(api.origins_for(case['type_id'])) == case['origins']
        codec = api.codec(case['type_id'])
        if case['non_codec']:
            assert isinstance(codec, api.NonCodec)
            continue
        assert codec.descriptor == descriptor
        assert codec.encode(codec.decode(json.loads(case['normal_wire']))) == case['normal_expected']
        assert codec.encode(codec.decode_with_defaults(json.loads(case['normal_wire']))) == case['default_expected']
    assert api.type_descriptor('missing') is None and api.origins_for('missing') == ()
    return cases, {'descriptors': len(cases), 'origins': sum(bool(case['origins']) for case in cases),
        'normal_roundtrips': sum(not case['non_codec'] for case in cases),
        'default_decodes': sum(not case['non_codec'] for case in cases),
        'params': sum(case['params'] for case in cases),
        'default_params': sum(case['params'] and case['has_defaults'] for case in cases),
        'no_default_types': sum(not case['has_defaults'] for case in cases),
        'tagged_unions': sum(case['descriptor']['kind'] == 'TaggedUnion' for case in cases),
        'records': sum(case['descriptor']['kind'] == 'Record' for case in cases)}


def rust_check(path) -> str:
    return 'let cases:serde_json::Value=serde_json::from_str(include_str!(' + json.dumps(str(path)) + '''))?;
for case in cases.as_array().ok_or("cases")? {
 let id=case["type_id"].as_str().ok_or("TypeId")?;
 let descriptor=adapter::type_descriptor(id)?.ok_or("descriptor")?; let expected=&case["descriptor"];
 assert_eq!(descriptor.kind,expected["kind"].as_str().ok_or("kind")?);
 assert_eq!(serde_json::to_value(descriptor.field_names)?,expected["field_names"]);
 assert_eq!(serde_json::to_value(descriptor.wire_tags)?,expected["wire_tags"]);
 assert_eq!(serde_json::to_value(descriptor.encoding)?,expected["encoding"]);
 let actual:Vec<_>=adapter::origins_for(id)?.into_iter().map(|origin|serde_json::json!({"source":{"repository":origin.source.repository,"revision":origin.source.revision,"path":origin.source.path,"content_digest":origin.source.content_digest},"locator":origin.locator})).collect();
 assert_eq!(serde_json::to_value(actual)?,case["origins"]);
 if case["non_codec"]==true {assert!(matches!(adapter::codec(id)?,adapter::CodecLookup::NonCodec(_)));continue;}
 let adapter::CodecLookup::Codec(codec)=adapter::codec(id)? else {return Err("codec".into())};assert_eq!(codec.descriptor(),descriptor);assert_eq!(codec.field_names(),descriptor.field_names);
 let wire=case["normal_wire"].as_str().ok_or("wire")?;
 let native=codec.decode(&cx,wire)?;assert_eq!(format!("{native:?}"),format!("DecodedValue {{ type_id: {id:?} }}"));
 let normal:serde_json::Value=serde_json::from_str(&codec.encode(&cx,native)?)?;assert_eq!(normal,case["normal_expected"],"{id}");
 let native=codec.decode_with_defaults(&cx,wire)?;let defaulted:serde_json::Value=serde_json::from_str(&codec.encode(&cx,native)?)?;assert_eq!(defaulted,case["default_expected"],"{id}");
}
assert!(adapter::type_descriptor("missing")?.is_none());assert!(adapter::origins_for("missing")?.is_empty());
'''


def typescript_check(cases: list) -> str:
    return 'const publicCases=JSON.parse(' + json.dumps(json.dumps(cases, ensure_ascii=False), ensure_ascii=False) + ''') as {type_id:string;descriptor:unknown;origins:unknown;non_codec:boolean;normal_wire:string;normal_expected:unknown;default_expected:unknown}[];
const stableJson=(value:unknown):string => value!==null&&typeof value==="object"?Array.isArray(value)?"["+value.map(stableJson).join(",")+"]":"{"+Object.keys(value).sort().map(key=>JSON.stringify(key)+":"+stableJson((value as Record<string,unknown>)[key])).join(",")+"}":JSON.stringify(value);
for(const item of publicCases){
 const descriptor=A.type_descriptor(item.type_id);check(stableJson(descriptor)===stableJson(item.descriptor));check(stableJson(A.origins_for(item.type_id))===stableJson(item.origins));
 const found=A.codec(item.type_id);if(item.non_codec){check(found.tag==="NonCodec");continue;}if(found.tag!=="Codec")throw new Error("codec");check(found.codec.descriptor===descriptor);
 check(stableJson(JSON.parse(found.codec.encode(found.codec.decode(item.normal_wire))))===stableJson(item.normal_expected));
 check(stableJson(JSON.parse(found.codec.encode(found.codec.decode_with_defaults(item.normal_wire))))===stableJson(item.default_expected));
}
check(A.type_descriptor("missing")===undefined);check(A.origins_for("missing").length===0);
'''


def java_check(path) -> str:
    return 'var publicCases=TypeSignatures.parseWire(java.nio.file.Files.readString(java.nio.file.Path.of(' + json.dumps(str(path)) + ''')));
for(var item:((necoherence.semantic.SemanticValues.ArrayValue)publicCases).items()) {
 String id=Adapter.string(item,"type_id");var descriptor=Adapter.type_descriptor(id).orElseThrow();var expected=Adapter.field(item,"descriptor");
 check(descriptor.kind().equals(Adapter.string(expected,"kind")));check(descriptor.field_names().equals(Adapter.items(expected,"field_names").stream().map(value->((necoherence.semantic.SemanticValues.StringValue)value).value()).toList()));check(descriptor.wire_tags().equals(Adapter.items(expected,"wire_tags").stream().map(value->((necoherence.semantic.SemanticValues.StringValue)value).value()).toList()));
 var encoding=Adapter.field(expected,"encoding");check(descriptor.encoding().equals(encoding instanceof necoherence.semantic.SemanticValues.StringValue value?java.util.Optional.of(value.value()):java.util.Optional.empty()));
 var actual=Adapter.origins_for(id);var expectedOrigins=Adapter.items(item,"origins");check(actual.size()==expectedOrigins.size());for(int i=0;i<actual.size();i++){var origin=actual.get(i);var expectedOrigin=expectedOrigins.get(i);var source=Adapter.field(expectedOrigin,"source");check(origin.source().repository().equals(Adapter.string(source,"repository")));check(origin.source().revision().equals(Adapter.string(source,"revision")));check(origin.source().path().equals(Adapter.string(source,"path")));check(origin.source().content_digest().equals(Adapter.string(source,"content_digest")));check(origin.locator().equals(Adapter.items(expectedOrigin,"locator").stream().map(value->((necoherence.semantic.SemanticValues.StringValue)value).value()).toList()));}
 if(((necoherence.semantic.SemanticValues.BooleanValue)Adapter.field(item,"non_codec")).value()){check(Adapter.codec(id) instanceof Adapter.NonCodec);continue;}
 var found=(Adapter.ValueCodec)Adapter.codec(id);check(found.descriptor().equals(descriptor));String wire=Adapter.string(item,"normal_wire");
 check(same(TypeSignatures.parseWire(found.encode(found.decode(wire))),Adapter.field(item,"normal_expected")));
 check(same(TypeSignatures.parseWire(found.encode(found.decode_with_defaults(wire))),Adapter.field(item,"default_expected")));
}
check(Adapter.type_descriptor("missing").isEmpty());check(Adapter.origins_for("missing").isEmpty());
'''


JAVA_EQUAL = '''static boolean same(necoherence.semantic.SemanticValues.WireValue left,necoherence.semantic.SemanticValues.WireValue right){
if(left instanceof necoherence.semantic.SemanticValues.ObjectValue a && right instanceof necoherence.semantic.SemanticValues.ObjectValue b)return a.members().size()==b.members().size()&&a.members().stream().allMatch(member->b.members().stream().anyMatch(other->other.key().equals(member.key())&&same(member.value(),other.value())));
if(left instanceof necoherence.semantic.SemanticValues.ArrayValue a && right instanceof necoherence.semantic.SemanticValues.ArrayValue b){if(a.items().size()!=b.items().size())return false;for(int i=0;i<a.items().size();i++)if(!same(a.items().get(i),b.items().get(i)))return false;return true;}return left.equals(right);}
'''


def gleam_check(cases: list) -> str:
    encoded=json.dumps(cases, ensure_ascii=False, separators=(',', ':'))
    return 'let assert Ok(public_cases)=values.parse_wire(' + gleam_quote(encoded) + ''')
let assert json.JsonValueArr(public_cases)=public_cases
let assert True=list.all(public_cases,fn(item){
 let assert Ok(id)=a.text(item,"type_id")
 let assert Some(descriptor)=a.type_descriptor(id)
 let assert Ok(expected)=a.field(item,"descriptor")
 let assert Ok(kind)=a.text(expected,"kind")
 let assert Ok(fields)=a.items(expected,"field_names")
 let fields=list.map(fields,fn(item){let assert json.JsonValueStr(value)=item value})
 let assert Ok(tags)=a.items(expected,"wire_tags")
 let tags=list.map(tags,fn(item){let assert json.JsonValueStr(value)=item value})
 let assert Ok(encoding)=a.field(expected,"encoding")
 let encoding=case encoding {json.JsonValueStr(value)->Some(value) _->None}
 let assert True=descriptor.kind==kind&&descriptor.field_names==fields&&descriptor.wire_tags==tags&&descriptor.encoding==encoding
 let assert Ok(expected_origins)=a.items(item,"origins")
 let expected_origins=list.map(expected_origins,fn(item){let assert Ok(source)=a.field(item,"source") let assert Ok(repository)=a.text(source,"repository") let assert Ok(revision)=a.text(source,"revision") let assert Ok(path)=a.text(source,"path") let assert Ok(digest)=a.text(source,"content_digest") let assert Ok(locator)=a.items(item,"locator") let locator=list.map(locator,fn(item){let assert json.JsonValueStr(value)=item value}) a.Origin(a.SourceIdentity(repository,revision,path,digest),locator)})
 let assert True=a.origins_for(id)==expected_origins
 let assert Ok(non_codec)=a.field(item,"non_codec")
 case non_codec {
  json.JsonValueBool(True)->{let assert a.NonCodec(_)=a.codec(id) True}
  _->{
   let assert a.ValueCodec(codec)=a.codec(id)
   let assert True=a.codec_descriptor(codec)==descriptor
   let assert Ok(wire)=a.text(item,"normal_wire")
   let assert Ok(native)=a.decode(codec,context,wire)
   let assert Ok(normal)=a.encode(context,native)
   let assert Ok(normal)=values.parse_wire(normal)
   let assert Ok(expected)=a.field(item,"normal_expected")
   let assert True=signatures.canonical(normal)==signatures.canonical(expected)
   let assert Ok(native)=a.decode_with_defaults(codec,context,wire)
   let assert Ok(defaulted)=a.encode(context,native)
   let assert Ok(defaulted)=values.parse_wire(defaulted)
   let assert Ok(expected)=a.field(item,"default_expected")
   let assert True=signatures.canonical(defaulted)==signatures.canonical(expected)
   True
  }
 }
})
let assert None=a.type_descriptor("missing")
let assert []=a.origins_for("missing")
'''
