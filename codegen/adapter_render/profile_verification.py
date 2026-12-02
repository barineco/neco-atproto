from __future__ import annotations

import json
from .public_operations import gleam_quote
from check.values.graphemes import official_vectors


def cases(source, protocol_source, signature: dict) -> dict:
    acceptance = json.loads((source.parent / 'contract/acceptance.json').read_bytes())
    rule = next(rule for rule in acceptance['rules'] if rule['id'] == 'minGraphemes')
    vectors, expected = official_vectors(rule, protocol_source)
    rules = signature['profile']['grapheme_rules']
    component = {'unicode_version': expected['identity']['unicode_version'], 'uax29_revision': str(expected['identity']['uax29_revision']), 'cluster_profile': expected['identity']['uax29_conformance'] + '-default-extended-grapheme-cluster-no-tailoring'}
    assert rules['component'] == component
    assert rules['table_sha256'] == expected['table_sha256']
    assert len(rules['sources']) == len(expected['sources']) == 6
    for item in rules['sources']:
        source = item['origin']['source']
        assert any(source['path'] == original['source_url'] and source['content_digest'] == original['sha256'] for original in expected['sources'])
    graphemes = [{'text': vector['text'], 'count': vector['count'], 'boundaries': [index for index, marker in enumerate(vector['markers']) if marker == '÷']} for vector in vectors]
    graphemes.append({'text': '', 'count': 0, 'boundaries': []})
    shapes = {node['id']: node['shape'] for node in signature['nodes']}
    def record(identity: str, active: frozenset[str]) -> dict | None:
        if identity in active:
            return None
        shape = shapes[identity]
        return shape['value'] if shape['tag'] == 'Record' else record(shape['fields']['target'], active | {identity}) if shape['tag'] == 'Alias' else None
    keys = []
    for identity in shapes:
        shape = record(identity, frozenset())
        rule = shape['key_rule'] if shape else None
        key = '2222222222222' if rule == 'tid' else rule[8:] if rule and rule.startswith('literal:') else 'example'
        keys.append({'type_id': identity, 'key': key, 'accepted': shape is not None})
        if shape:
            keys.extend([{'type_id': identity, 'key': invalid, 'accepted': False} for invalid in ('', '/', '..')])
    keys.append({'type_id': 'missing', 'key': 'example', 'accepted': False})
    return {'graphemes': graphemes, 'record_keys': keys, 'profile': {'component': component, 'table_sha256': expected['table_sha256'], 'sources': rules['sources']}}


def python_check(api, plan: dict) -> dict:
    for item in plan['graphemes']:
        assert api.grapheme_count(item['text']) == item['count']
    for item in plan['record_keys']:
        try:
            returned = api.validate_record_key(item['type_id'], item['key'])
            assert item['accepted'] and returned == item['key']
        except api.ValueFailure:
            assert not item['accepted']
    profile = api.grapheme_profile()
    assert profile['component'] == plan['profile']['component']
    assert profile['table_sha256'] == plan['profile']['table_sha256']
    assert list(profile['sources']) == plan['profile']['sources']
    return {'grapheme_vectors': len(plan['graphemes']), 'record_key_cases': len(plan['record_keys']), 'grapheme_profile_sources': len(profile['sources'])}


def rust_check(path) -> str:
    return 'let profile_cases:serde_json::Value=serde_json::from_str(include_str!(' + json.dumps(str(path)) + '''))?;
for item in profile_cases["graphemes"].as_array().ok_or("grapheme cases")? {
let text=item["text"].as_str().ok_or("text")?;assert_eq!(serde_json::to_value(adapter::grapheme_count(&cx,text)?)?,item["count"]);
}
for item in profile_cases["record_keys"].as_array().ok_or("record keys")? {
let key=item["key"].as_str().ok_or("key")?;let result=adapter::validate_record_key(&cx,item["type_id"].as_str().ok_or("TypeId")?,key);assert_eq!(result.is_ok(),item["accepted"]==true);if let Ok(value)=result {assert_eq!(value,key);}
}
let profile=adapter::grapheme_profile(&cx)?;let source_values:Vec<_>=profile.sources.into_iter().map(|source|serde_json::json!({"role":source.role,"origin":{"source":{"repository":source.origin.source.repository,"revision":source.origin.source.revision,"path":source.origin.source.path,"content_digest":source.origin.source.content_digest},"locator":source.origin.locator}})).collect();
let observed=serde_json::json!({"component":{"unicode_version":profile.component.unicode_version,"uax29_revision":profile.component.uax29_revision,"cluster_profile":profile.component.cluster_profile},"table_sha256":profile.table_sha256,"sources":source_values});assert_eq!(observed,profile_cases["profile"]);
'''


def typescript_check(plan: dict) -> str:
    return 'const profileCases=JSON.parse(' + json.dumps(json.dumps(plan, ensure_ascii=False), ensure_ascii=False) + ''') as {graphemes:{text:string;count:number}[];record_keys:{type_id:string;key:string;accepted:boolean}[];profile:unknown};
for(const item of profileCases.graphemes){check(A.grapheme_count(item.text)===BigInt(item.count));}
for(const item of profileCases.record_keys){let accepted=false;try{accepted=A.validate_record_key(item.type_id,item.key)===item.key;}catch{}check(accepted===item.accepted);}
check(stableJson(A.grapheme_profile())===stableJson(profileCases.profile));
'''


def java_check(path) -> str:
    return 'var profileCases=TypeSignatures.parseWire(java.nio.file.Files.readString(java.nio.file.Path.of(' + json.dumps(str(path)) + ''')));
for(var item:Adapter.items(profileCases,"graphemes")){String text=Adapter.string(item,"text");int count=((necoherence.semantic.SemanticValues.IntegerValue)Adapter.field(item,"count")).value().intValueExact();check(Adapter.grapheme_count(text)==count);}
for(var item:Adapter.items(profileCases,"record_keys")){boolean accepted=false;try{accepted=Adapter.validate_record_key(Adapter.string(item,"type_id"),Adapter.string(item,"key")).equals(Adapter.string(item,"key"));}catch(necoherence.semantic.SemanticValues.ValueRejection failure){}check(accepted==((necoherence.semantic.SemanticValues.BooleanValue)Adapter.field(item,"accepted")).value());}
var profile=Adapter.grapheme_profile();var expectedProfile=Adapter.field(profileCases,"profile");var component=Adapter.field(expectedProfile,"component");check(profile.component().unicode_version().equals(Adapter.string(component,"unicode_version")));check(profile.component().uax29_revision().equals(Adapter.string(component,"uax29_revision")));check(profile.component().cluster_profile().equals(Adapter.string(component,"cluster_profile")));check(profile.table_sha256().equals(Adapter.string(expectedProfile,"table_sha256")));var expectedSources=Adapter.items(expectedProfile,"sources");check(profile.sources().size()==expectedSources.size());for(int i=0;i<expectedSources.size();i++){var actual=profile.sources().get(i);var expected=expectedSources.get(i);check(actual.role().equals(Adapter.string(expected,"role")));var origin=Adapter.field(expected,"origin");var source=Adapter.field(origin,"source");check(actual.origin().source().repository().equals(Adapter.string(source,"repository")));check(actual.origin().source().revision().equals(Adapter.string(source,"revision")));check(actual.origin().source().path().equals(Adapter.string(source,"path")));check(actual.origin().source().content_digest().equals(Adapter.string(source,"content_digest")));check(actual.origin().locator().equals(Adapter.items(origin,"locator").stream().map(value->((necoherence.semantic.SemanticValues.StringValue)value).value()).toList()));}
'''


def gleam_check(plan: dict) -> str:
    return 'let assert Ok(profile_cases)=values.parse_wire(' + gleam_quote(json.dumps(plan, ensure_ascii=False, separators=(',', ':'))) + ''')
let assert Ok(graphemes)=a.items(profile_cases,"graphemes")
let assert True=list.all(graphemes,fn(item){
 let assert Ok(text)=a.text(item,"text") let assert Ok(json.JsonValueNum(count))=a.field(item,"count")
 a.grapheme_count(context,text)==Ok(count)
})
let assert Ok(record_keys)=a.items(profile_cases,"record_keys")
let assert True=list.all(record_keys,fn(item){let assert Ok(id)=a.text(item,"type_id") let assert Ok(key)=a.text(item,"key") let assert Ok(json.JsonValueBool(accepted))=a.field(item,"accepted") case a.validate_record_key(context,id,key) {Ok(value)->accepted&&value==key Error(_)->!accepted}})
let assert Ok(profile)=a.grapheme_profile(context)
let assert Ok(expected)=a.field(profile_cases,"profile")
let assert Ok(component)=a.field(expected,"component")
let assert Ok(unicode_version)=a.text(component,"unicode_version") let assert Ok(uax29_revision)=a.text(component,"uax29_revision") let assert Ok(cluster_profile)=a.text(component,"cluster_profile")
let assert True=profile.component==a.GraphemeComponent(unicode_version,uax29_revision,cluster_profile)
let assert Ok(digest)=a.text(expected,"table_sha256") let assert True=profile.table_sha256==digest
let assert Ok(sources)=a.items(expected,"sources")
let sources=list.map(sources,fn(item){let assert Ok(role)=a.text(item,"role") let assert Ok(origin)=a.field(item,"origin") let assert Ok(source)=a.field(origin,"source") let assert Ok(repository)=a.text(source,"repository") let assert Ok(revision)=a.text(source,"revision") let assert Ok(path)=a.text(source,"path") let assert Ok(digest)=a.text(source,"content_digest") let assert Ok(locator)=a.items(origin,"locator") let locator=list.map(locator,fn(value){let assert json.JsonValueStr(value)=value value}) a.GraphemeSource(role,a.Origin(a.SourceIdentity(repository,revision,path,digest),locator))})
let assert True=profile.sources==sources
'''
