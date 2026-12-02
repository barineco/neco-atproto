from __future__ import annotations

import json
from .public_operations import gleam_quote


def cases(signature: dict) -> dict:
    return {
        'defined': [binding['name'] for binding in signature['profile']['format_bindings']],
        'unknown': ['missing', '', 'NSID'],
        'recognized': [
            {'name': 'nsid', 'text': 'com.example.action', 'accepted': True},
            {'name': 'nsid', 'text': 'com.example.*', 'accepted': False},
            {'name': 'language', 'text': 'en-US', 'accepted': True},
            {'name': 'language', 'text': 'en_US', 'accepted': False},
            {'name': 'did', 'text': 'did:plc:abc', 'accepted': True},
            {'name': 'did', 'text': 'did:plc:', 'accepted': False},
            {'name': 'record-key', 'text': 'example', 'accepted': True},
            {'name': 'record-key', 'text': '/', 'accepted': False},
            {'name': 'handle', 'text': 'example.com', 'accepted': True},
            {'name': 'handle', 'text': 'localhost', 'accepted': False},
        ],
    }


def python_check(api, plan: dict) -> dict:
    for name in plan['defined']:
        assert api.format_defined(name)
    for name in plan['unknown']:
        assert not api.format_defined(name)
        assert api.recognize_format(name, 'com.example.action') is None
    for item in plan['recognized']:
        assert api.recognize_format(item['name'], item['text']) is item['accepted']
    return {'format_bindings': len(plan['defined']), 'unknown_formats': len(plan['unknown']), 'recognition_cases': len(plan['recognized'])}


def rust_check(path) -> str:
    return 'let format_cases:serde_json::Value=serde_json::from_str(include_str!(' + json.dumps(str(path)) + '''))?;
for name in format_cases["defined"].as_array().ok_or("formats")? {assert!(adapter::format_defined(&cx,name.as_str().ok_or("name")?));}
for name in format_cases["unknown"].as_array().ok_or("unknown formats")? {let name=name.as_str().ok_or("name")?;assert!(!adapter::format_defined(&cx,name));assert_eq!(adapter::recognize_format(&cx,name,"com.example.action"),None);}
for item in format_cases["recognized"].as_array().ok_or("format cases")? {assert_eq!(adapter::recognize_format(&cx,item["name"].as_str().ok_or("name")?,item["text"].as_str().ok_or("text")?),Some(item["accepted"].as_bool().ok_or("accepted")?));}
'''


def typescript_check(plan: dict) -> str:
    return 'const formatCases=' + json.dumps(plan, ensure_ascii=False) + ''';
for(const name of formatCases.defined)check(A.format_defined(name));
for(const name of formatCases.unknown){check(!A.format_defined(name));check(A.recognize_format(name,"com.example.action")===undefined);}
for(const item of formatCases.recognized)check(A.recognize_format(item.name,item.text)===item.accepted);
'''


def java_check(path) -> str:
    return 'var formatCases=TypeSignatures.parseWire(java.nio.file.Files.readString(java.nio.file.Path.of(' + json.dumps(str(path)) + ''')));
for(var value:Adapter.items(formatCases,"defined"))check(Adapter.format_defined(((necoherence.semantic.SemanticValues.StringValue)value).value()));
for(var value:Adapter.items(formatCases,"unknown")){String name=((necoherence.semantic.SemanticValues.StringValue)value).value();check(!Adapter.format_defined(name));check(Adapter.recognize_format(name,"com.example.action").isEmpty());}
for(var item:Adapter.items(formatCases,"recognized"))check(Adapter.recognize_format(Adapter.string(item,"name"),Adapter.string(item,"text")).equals(java.util.Optional.of(((necoherence.semantic.SemanticValues.BooleanValue)Adapter.field(item,"accepted")).value())));
'''


def gleam_check(plan: dict) -> str:
    return 'let assert Ok(format_cases)=values.parse_wire(' + gleam_quote(json.dumps(plan, ensure_ascii=False, separators=(',', ':'))) + ''')
let assert Ok(defined)=a.items(format_cases,"defined")
let assert True=list.all(defined,fn(value){let assert json.JsonValueStr(name)=value a.format_defined(context,name)})
let assert Ok(unknown)=a.items(format_cases,"unknown")
let assert True=list.all(unknown,fn(value){let assert json.JsonValueStr(name)=value !a.format_defined(context,name)&&a.recognize_format(context,name,"com.example.action")==None})
let assert Ok(recognized)=a.items(format_cases,"recognized")
let assert True=list.all(recognized,fn(item){let assert Ok(name)=a.text(item,"name") let assert Ok(text)=a.text(item,"text") let assert Ok(json.JsonValueBool(accepted))=a.field(item,"accepted") a.recognize_format(context,name,text)==Some(accepted)})
'''
