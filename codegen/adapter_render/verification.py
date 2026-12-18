from __future__ import annotations

import argparse
import importlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import types
sys.dont_write_bytecode = True

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import adapter_render
from adapter_render import codec_verification, format_verification, profile_verification
import render

TEXT_ID = "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide"


def python_consumer(output: Path, supplier: Path, adapter: dict, signature: dict, exact: bytes) -> dict:
    sys.path.insert(0, str(supplier / "python/src"))
    for key in tuple(sys.modules):
        if key == "neco_atproto" or key.startswith("neco_atproto."):
            del sys.modules[key]
    package = types.ModuleType("neco_atproto")
    package.__path__ = [str(output / "packages/python/src/neco_atproto")]
    sys.modules["neco_atproto"] = package
    api = importlib.import_module("neco_atproto.adapter")
    assert api.ADAPTER_JSON.encode() == exact
    noncodec = {item["marker_type"] for item in adapter["permission_sets"]}
    for node in signature["nodes"]:
        expected = api.NonCodec if node["id"] in noncodec else api.ValueCodec
        assert isinstance(api.codec(node["id"]), expected)
    assert isinstance(api.codec("missing"), api.UnknownType)
    codec = api.codec(TEXT_ID)
    assert codec.encode(codec.decode('"hello"')) == '"hello"'
    assert api.OPERATIONS == {item["identity"]: item for item in adapter["operations"]}
    assert api.SUBSCRIPTIONS == {item["identity"]: item for item in adapter["subscriptions"]}
    assert api.PERMISSION_SETS == {item["identity"]: item for item in adapter["permission_sets"]}
    assert api.EXTERNAL_CATALOG == adapter["external"]
    assert api.AUTH_BASIS == {item["identity"]: item["auth_basis"] for item in adapter["operations"] + adapter["subscriptions"]}
    assert list(api.ANNOTATIONS) == signature["annotations"]
    for item in signature["annotations"]:
        assert item in api.annotations_for(item["target"])
    for group in signature["groups"]:
        assert api.group(group["id"]) == group
    return {"compile_load": "passed", "coverage": len(signature["nodes"])}


def consumers(output: Path, supplier: Path, adapter_bytes: bytes, signature_bytes: bytes, temporary: Path, source: Path, protocol_source: Path) -> dict:
    adapter, signature = json.loads(adapter_bytes), json.loads(signature_bytes)
    expected_types, expected_operations = len(signature["nodes"]), len(adapter["operations"])
    markers = [item["marker_type"] for item in adapter["permission_sets"]]
    codec_count = expected_types - len(markers)
    descriptions = [item for item in signature["annotations"] if item["target"]["tag"] == "Group" and item["key"] == "description"]
    assertions = {"types": expected_types, "codecs": codec_count, "non_codecs": len(markers), "operations": expected_operations, "subscriptions": len(adapter["subscriptions"]), "annotations": len(signature["annotations"]), "document_descriptions": len(descriptions), "permission_sets": len(markers), "external_bindings": len(adapter["external"]["bindings"])}
    results = {"python": python_consumer(output, supplier, adapter, signature, adapter_bytes)}
    cases, public_counts = codec_verification.python_check(sys.modules["neco_atproto.adapter"], signature, adapter)
    assertions["public_operations"] = public_counts
    profile_plan = profile_verification.cases(source, protocol_source, signature)
    assertions["profile_operations"] = profile_verification.python_check(sys.modules["neco_atproto.adapter"], profile_plan)
    format_plan = format_verification.cases(signature)
    assertions["format_operations"] = format_verification.python_check(sys.modules["neco_atproto.adapter"], format_plan)
    temporary.mkdir(parents=True, exist_ok=True)
    cases_path = temporary / "public-cases.json"
    cases_path.write_text(json.dumps(cases, ensure_ascii=False))
    profile_path = temporary / "profile-cases.json"
    profile_path.write_text(json.dumps(profile_plan, ensure_ascii=False))
    format_path = temporary / "format-cases.json"
    format_path.write_text(json.dumps(format_plan, ensure_ascii=False))
    rust = temporary / "rust"
    (rust / "src").mkdir(parents=True)
    (rust / "Cargo.toml").write_text('[package]\nname="adapter-consumer"\nversion="0.1.0"\nedition="2021"\n[workspace]\n[dependencies]\nnecoherence={path=' + json.dumps(str(supplier / "rust")) + '}\nserde={version="1",features=["derive"]}\nserde_json="1"\n')
    rust_main = '#[path=' + json.dumps(str(output / render.OUTPUTS["rust"])) + ']\npub mod lexicon;\n#[path=' + json.dumps(str(output / render.ADAPTER_OUTPUTS["rust"])) + ']\npub mod adapter;\nfn main()->Result<(),Box<dyn std::error::Error>> {\nlet library=adapter::library()?;\n'
    rust_main += f'assert_eq!(adapter::ADAPTER_JSON,{json.dumps(adapter_bytes.decode(), ensure_ascii=False)});\nassert_eq!(library.operations.len(),{expected_operations});\nassert_eq!(library.permission_sets.len(),{len(markers)});\n'
    rust_main += 'assert!(library.operation("com.atproto.server.createSession").is_some());\n'
    rust_main += 'for id in adapter::type_ids()? { match adapter::codec(id)? { adapter::CodecLookup::Codec(_) => {}, adapter::CodecLookup::NonCodec(_) => assert!(' + json.dumps(markers).replace('[', '&[') + '.contains(id)), adapter::CodecLookup::UnknownType => panic!("missing codec") } }\n'
    rust_main += f'let metadata=adapter::signature_metadata()?; assert_eq!(metadata.annotations.len(),{len(signature["annotations"])});\n'
    rust_main += 'let expected=necoherence::exact_json::parse_json_text(' + json.dumps(json.dumps(descriptions, ensure_ascii=False), ensure_ascii=False) + ')?; let necoherence::exact_json::JsonValue::Arr(items) = expected else { return Err("annotations".into()); }; for item in &items { let necoherence::exact_json::JsonValue::Obj(ref fields) = item else { return Err("annotation item".into()); }; let target = fields.iter().find(|(k, _)| k == "target").map(|(_, v)| v).ok_or("target")?; assert!(metadata.annotations_for(target).any(|actual| actual == item)); }\n'
    for permission in adapter["permission_sets"]:
        rust_main += 'let permission=library.permission_set(' + json.dumps(permission["identity"]) + ').ok_or("permission-set")?;\n' + f'assert_eq!(permission.permissions.len(),{len(permission["permissions"])});\n' + 'assert!(matches!(adapter::codec(&permission.marker_type)?,adapter::CodecLookup::NonCodec(_)));\n'
    declared_auth = {item["identity"]: item["auth_basis"]["status"] for item in adapter["operations"] + adapter["subscriptions"]}
    rust_main += 'let auth:std::collections::BTreeMap<&str,&str>=' + json.dumps(sorted(declared_auth.items())).replace('[[', 'std::collections::BTreeMap::from([(').replace('], [', '), (').replace(']]', ')])') + ';\nfor item in &library.operations { assert_eq!(Some(&item.auth_basis.status.as_str()),auth.get(item.identity.as_str())); }\nfor item in &library.subscriptions { assert_eq!(Some(&item.auth_basis.status.as_str()),auth.get(item.identity.as_str())); }\nlet context=lexicon::generation_context()?; let checked=necoherence::semantic_exchange::verify_generation(&context)?; let cx=lexicon::Context::new(&checked)?;\nlet adapter::CodecLookup::Codec(codec)=adapter::codec(' + json.dumps(TEXT_ID) + ')? else {return Err("lookup".into())};\nlet value=codec.decode(&cx,"\\\"hello\\\"")?; assert_eq!(value.type_id(),codec.type_id); assert_eq!(codec.encode(&cx,value)?,"\\\"hello\\\"");\nOk(())}\n'
    rust_main = rust_main.replace("Ok(())}\n", codec_verification.rust_check(cases_path) + profile_verification.rust_check(profile_path) + format_verification.rust_check(format_path) + "Ok(())}\n")
    (rust / "src/main.rs").write_text(rust_main)
    render.command(["cargo", "run", "--quiet", "--manifest-path", str(rust / "Cargo.toml")])
    results["rust"] = {"compile_load": "passed", "coverage": expected_types}
    ts = temporary / "typescript"
    ts.mkdir()
    package = ts / "supplier"
    package.mkdir()
    (package / "node_modules").symlink_to(supplier / "typescript/node_modules", target_is_directory=True)
    (package / "package.json").write_text(json.dumps({"name": "necoherence", "type": "module", "exports": {".": {"types": "./dist/index.d.ts", "import": "./dist/index.js"}}}))
    (package / "tsconfig.json").write_text(json.dumps({"compilerOptions": {"target": "ES2022", "module": "NodeNext", "moduleResolution": "NodeNext", "strict": True, "declaration": True, "lib": ["ES2022"], "types": ["node"], "typeRoots": [str(supplier / "typescript/node_modules/@types")], "noUncheckedIndexedAccess": True, "exactOptionalPropertyTypes": True, "rootDir": str(supplier / "typescript/src"), "outDir": str(package / "dist")}, "include": [str(supplier / "typescript/src/**/*.ts")]}))
    render.command([str(supplier / "typescript/node_modules/.bin/tsc"), "--project", str(package / "tsconfig.json")])
    (ts / "node_modules").mkdir()
    (ts / "node_modules/necoherence").symlink_to(package, target_is_directory=True)
    (ts / "package.json").write_text('{"type":"module"}')
    for kind, mapping in (("lexicon", render.OUTPUTS), ("adapter", render.ADAPTER_OUTPUTS)):
        shutil.copyfile(output / mapping["typescript"], ts / (kind + ".ts"))
    (ts / "tsconfig.json").write_text(json.dumps({"compilerOptions": {"target": "ES2022", "module": "NodeNext", "moduleResolution": "NodeNext", "strict": True, "outDir": "dist"}, "include": ["*.ts"]}))
    ts_main = 'import * as A from "./adapter.js";\nconst check=(value:boolean)=>{if(!value)throw new Error("adapter invariant");};\n'
    ts_main += f'check(A.ADAPTER_JSON==={json.dumps(adapter_bytes.decode(), ensure_ascii=False)});\ncheck(A.CODECS.size==={codec_count});\ncheck(A.operations.size==={expected_operations});\ncheck(A.permissionSets.size==={len(markers)});\n'
    ts_main += 'for(const id of ' + json.dumps([n['id'] for n in signature['nodes']]) + ') check(A.codec(id).tag===((' + json.dumps(markers) + ' as string[]).includes(id)?"NonCodec":"Codec"));\n'
    ts_main += 'check(A.codec("missing").tag==="UnknownType");\ncheck(A.authBasis.size===' + str(len(declared_auth)) + ');\nfor(const [id,status] of ' + json.dumps(sorted(declared_auth.items())) + ' as const) check(A.authBasis.get(id)?.status===status);\n'
    for permission in adapter["permission_sets"]:
        ts_main += 'const permission=A.permissionSet(' + json.dumps(permission["identity"]) + '); if(!permission)throw new Error("permission-set");\n' + f'check(permission.permissions.length==={len(permission["permissions"])});\n' + 'check(A.codec(permission.marker_type).tag==="NonCodec");\n'
    ts_main += 'for(const item of ' + json.dumps(descriptions, ensure_ascii=False) + ' as const) check(A.annotationsFor(item.target).some(actual=>JSON.stringify(actual)===JSON.stringify(item)));\n'
    ts_main += 'const result=A.codec(' + json.dumps(TEXT_ID) + '); if(result.tag!=="Codec")throw new Error("lookup");check(result.codec.encode(result.codec.decode("\\\"hello\\\""))==="\\\"hello\\\"");\n'
    ts_main += codec_verification.typescript_check(cases)
    ts_main += profile_verification.typescript_check(profile_plan)
    ts_main += format_verification.typescript_check(format_plan)
    (ts / "consumer.ts").write_text(ts_main)
    render.command([str(render.ROOT / "packages/typescript/node_modules/.bin/tsc"), "--project", str(ts / "tsconfig.json")])
    render.command(["node", str(ts / "dist/consumer.js")])
    results["typescript"] = {"strict_nodenext_compile_load": "passed", "coverage": expected_types}
    java = temporary / "java"
    java.mkdir()
    (java / "classes").mkdir()
    java_main = 'package consumer;\nimport neco.atproto.lexicon.Lexicon;\nimport neco.atproto.adapter.Adapter;\nimport necoherence.semantic.TypeSignatures;\npublic class Consumer {static void check(boolean value){if(!value)throw new IllegalStateException("adapter invariant");}\npublic static void main(String[] args)throws Exception {\n'
    java_main += f'check(Adapter.CODECS.size()=={codec_count});check(Adapter.OPERATIONS.size()=={expected_operations});check(Adapter.PERMISSION_SETS.size()=={len(markers)});\n'
    java_main += 'for(String id:Lexicon.CODECS.keySet())check(Adapter.codec(id) instanceof Adapter.ValueCodec || Adapter.codec(id) instanceof Adapter.NonCodec);\ncheck(Adapter.codec("missing") instanceof Adapter.UnknownType);\n'
    java_main += 'var auth=new java.util.HashMap<String,String>();\n' + ''.join('auth.put(' + json.dumps(k) + ',' + json.dumps(v) + ');\n' for k, v in sorted(declared_auth.items())) + 'for(var item:Adapter.OPERATIONS)check(item.authBasis().status().equals(auth.get(item.identity())));\n'
    for permission in adapter["permission_sets"]:
        java_main += 'var permission=Adapter.permissionSet(' + json.dumps(permission["identity"]) + ').orElseThrow();\n' + f'check(permission.permissions().size()=={len(permission["permissions"])});\n' + 'check(Adapter.codec(permission.markerType()) instanceof Adapter.NonCodec);\n'
    for description in descriptions:
        java_main += 'var annotation' + str(descriptions.index(description)) + '=TypeSignatures.parseWire(' + json.dumps(json.dumps(description, ensure_ascii=False), ensure_ascii=False) + '); check(Adapter.annotationsFor(Adapter.field(annotation' + str(descriptions.index(description)) + ',"target")).contains(annotation' + str(descriptions.index(description)) + '));\n'
    java_main += 'roundtrip(Adapter.CODECS.get(' + json.dumps(TEXT_ID) + '));\n}\nstatic <T> void roundtrip(Lexicon.Codec<T> codec)throws Exception {T value=codec.decoder().decode("\\\"hello\\\"");check(codec.encoder().encode(value).equals("\\\"hello\\\""));}\n}\n'
    java_main = java_main.replace("roundtrip(Adapter.CODECS", codec_verification.java_check(cases_path) + profile_verification.java_check(profile_path) + format_verification.java_check(format_path) + "roundtrip(Adapter.CODECS")
    java_main = java_main.replace("static <T> void roundtrip", codec_verification.JAVA_EQUAL + "static <T> void roundtrip")
    (java / "Consumer.java").write_text(java_main)
    render.command([str(render.JAVA_HOME / "bin/javac"), "--release", "21", "-d", str(java / "classes"), *map(str, sorted((supplier / "java/src/main/java").rglob("*.java"))), str(output / render.OUTPUTS["java"]), str(output / render.ADAPTER_OUTPUTS["java"]), str(java / "Consumer.java")])
    render.command([str(render.JAVA_HOME / "bin/java"), "-cp", str(java / "classes"), "consumer.Consumer"])
    results["java"] = {"openjdk21_compile_load": "passed", "coverage": expected_types}
    gleam = temporary / "gleam"
    (gleam / "src/neco_atproto").mkdir(parents=True)
    for kind, mapping in (("lexicon", render.OUTPUTS), ("adapter", render.ADAPTER_OUTPUTS)):
        shutil.copyfile(output / mapping["gleam"], gleam / "src/neco_atproto" / (kind + ".gleam"))
    (gleam / "gleam.toml").write_text('name="adapter_consumer"\nversion="0.1.0"\ntarget="erlang"\n[dependencies]\ngleam_stdlib=">= 1.0.0 and < 2.0.0"\nnecoherence={path=' + json.dumps(str(supplier / "gleam")) + '}\n')
    gleam_main = 'import gleam/list\nimport gleam/option.{Some, None}\nimport neco_atproto/adapter as a\nimport neco_atproto/lexicon\nimport necoherence/exact_json as json\nimport necoherence/semantic_signatures as signatures\nimport necoherence/semantic_generation_values as values\npub fn main() {\nlet assert Ok(library)=a.initialize()\n'
    gleam_main += f'let assert Ok(all)=a.operations(library)\nlet assert {expected_operations}=list.length(all)\nlet assert Ok(permissions)=a.permission_sets(library)\nlet assert {len(markers)}=list.length(permissions)\n'
    gleam_main += 'let assert Ok(Some(_))=a.operation(library,"com.atproto.server.createSession")\nlet assert True=list.all(a.type_ids, fn(id) { case a.codec(id) { a.ValueCodec(_) -> True a.NonCodec(_) -> list.contains(' + adapter_render.text(markers) + ',id) _ -> False } })\n'
    for permission in adapter["permission_sets"]:
        gleam_main += 'let assert Ok(Some(permission))=a.permission_set(library,' + json.dumps(permission["identity"]) + ')\n' + f'let assert {len(permission["permissions"])}=list.length(permission.permissions)\n' + 'let assert a.NonCodec(_)=a.codec(permission.marker_type)\n'
    for index, description in enumerate(descriptions):
        gleam_main += f'let assert Ok(annotation{index})=values.parse_wire(' + adapter_render.gleam_quote(adapter_render.text(description)) + f')\nlet assert Ok(target{index})=a.field(annotation{index},"target")\nlet assert Ok(annotations{index})=a.annotations_for(library,target{index})\nlet assert True=list.contains(annotations{index},annotation{index})\n'
    gleam_main += 'let assert Ok(context)=lexicon.initialize()\nlet assert a.ValueCodec(codec)=a.codec(' + json.dumps(TEXT_ID) + ')\nlet assert Ok(value)=a.decode(codec,context,"\\\"hello\\\"")\nlet assert Ok("\\\"hello\\\"")=a.encode(context,value)\n}\n'
    gleam_main = gleam_main.removesuffix("}\n") + codec_verification.gleam_check(cases) + profile_verification.gleam_check(profile_plan) + format_verification.gleam_check(format_plan) + "}\n"
    (gleam / "src/consumer.gleam").write_text(gleam_main)
    render.command(["gleam", "run", "-m", "consumer"], gleam)
    results["gleam"] = {"build_load": "passed", "coverage": expected_types}
    return {"counts": assertions, "languages": results}


def fixture_inputs(original: Path, supplier: Path, corpus_root: Path, output: Path, temporary: Path) -> None:
    corpus = json.loads((corpus_root / "corpus-359-manifest.json").read_bytes())
    row = next(item for item in corpus["files"] if item["id"] == "app.bsky.authFullApp")
    payload = render.command(["git", "-C", str(render.ROOT), "show", corpus["source_commit"] + ":" + row["vendored_path"]]).encode()
    if render.digest(payload) != row["sha256"]:
        raise ValueError("permission corpus fixture digest")
    source = {key: row[key] for key in ("repository", "revision", "path")}
    source.update(content_digest=row["sha256"], expected_identity=row["id"], bytes=list(payload))
    (temporary / "source.json").write_text(json.dumps(source))
    native = temporary / "fixture"
    (native / "src").mkdir(parents=True)
    (native / "Cargo.toml").write_text('[package]\nname="adapter-fixture"\nversion="0.1.0"\nedition="2021"\n[workspace]\n[dependencies]\nnecoherence={path=' + json.dumps(str(supplier / "rust")) + '}\nneco-atproto-adapter={path=' + json.dumps(str(render.ROOT / "codegen/adapter")) + '}\nserde_json="1"\n')
    (native / "src/main.rs").write_text('''use necoherence::{semantic_exchange as wire,signature_admission as admission,type_signatures::*};
use neco_atproto_adapter as adapter;
fn main()->Result<(),Box<dyn std::error::Error>> {
let args:Vec<_>=std::env::args().collect();let original=std::path::Path::new(&args[1]);let output=std::path::Path::new(&args[3]);std::fs::create_dir_all(output)?;
let mut library=wire::decode_type_signatures(&std::fs::read_to_string(original.join("signature-library.json"))?)?;
let mut at=adapter::AtAdapterLibrary::decode(&std::fs::read(original.join("adapter-library.json"))?,&library)?;
let source:serde_json::Value=serde_json::from_slice(&std::fs::read(&args[2])?)?;
let text=|key:&str|->Result<String,Box<dyn std::error::Error>>{Ok(source[key].as_str().ok_or("source string")?.to_owned())};
let input=adapter::SourceDocument{repository:text("repository")?,revision:text("revision")?,path:text("path")?,content_digest:text("content_digest")?,expected_identity:text("expected_identity")?,bytes:source["bytes"].as_array().ok_or("source bytes")?.iter().map(|v|Ok(u8::try_from(v.as_u64().ok_or("byte")?)?)).collect::<Result<Vec<_>,Box<dyn std::error::Error>>>()?};
let (fixture,typed)=adapter::assemble_adapter(adapter::translate("fixture","1",&[input])?,adapter::AdapterInputs::default())?;
for source in fixture.sources {if !library.sources.contains(&source){library.sources.push(source);}}
for source in typed.sources {if !at.sources.contains(&source){at.sources.push(source);}}
library.nodes.extend(fixture.nodes);library.definitions.extend(fixture.definitions);library.groups.extend(fixture.groups);library.annotations.extend(fixture.annotations);library.provenance.extend(fixture.provenance);
at.definitions.extend(typed.definitions);at.values.extend(typed.values);at.permission_sets.extend(typed.permission_sets);
let shape=library.nodes.iter().find(|node|matches!(node.shape,ValueTypeShape::Boolean(_))).ok_or("boolean fixture")?.shape.clone();
library.nodes.insert(0,TypeNodeInput{id:"0.permutation@/defs/main".into(),shape});library.nodes.reverse();
let original_exchange=wire::decode_signature_generation(&std::fs::read_to_string(original.join("exchange.json"))?)?;
let exchange=admission::assemble_signature_generation(library,None,original_exchange.entrypoints)?;
admission::admit_signature_generation(&exchange.basis,exchange.clone())?;
std::fs::write(output.join("signature-library.json"),wire::encode_type_signatures(&exchange.signatures)?)?;
std::fs::write(output.join("adapter-library.json"),at.encode(&exchange.signatures)?)?;
std::fs::write(output.join("basis.json"),wire::encode_signature_basis(&exchange.basis)?)?;
std::fs::write(output.join("exchange.json"),wire::encode_signature_generation(&exchange)?)?;
Ok(())
}
''')
    render.command(["cargo", "run", "--quiet", "--manifest-path", str(native / "Cargo.toml"), "--", str(original), str(temporary / "source.json"), str(output)])


def main() -> None:
    parser = argparse.ArgumentParser()
    for key in ("source", "protocol-source", "permission-source", "necoherence"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--necoherence-oid", required=True)
    parser.add_argument("--output", type=Path, default=render.ROOT)
    args = parser.parse_args()
    supplier = args.necoherence.resolve()
    render.validate_supplier(supplier, args.necoherence_oid)
    inputs = render.validate_permission_source(args.permission_source, args.source, args.protocol_source)
    with tempfile.TemporaryDirectory(prefix="adapter-verification-") as directory:
        temporary = Path(directory)
        generated = []
        for index, output in enumerate((args.output, temporary / "repeated")):
            input_root = temporary / f"inputs-{index}"
            render.command(["cargo", "run", "--quiet", "--manifest-path", str(render.ROOT / "codegen/generator/Cargo.toml"), "--", *render.generator_arguments(args.source, args.protocol_source, args.permission_source, supplier, args.necoherence_oid, input_root)])
            generated.append(input_root)
            render.render_all(input_root / "exchange.json", input_root / "basis.json", input_root / "adapter-library.json", input_root / "signature-library.json", input_root / "report.json", output, supplier, args.necoherence_oid, inputs)
        for name in ("signature-library.json", "adapter-library.json", "basis.json", "exchange.json", "report.json"):
            assert (generated[0] / name).read_bytes() == (generated[1] / name).read_bytes(), name
        for relative in [*render.OUTPUTS.values(), *render.ADAPTER_OUTPUTS.values(), "codegen/generated-manifest.json"]:
            assert (args.output / relative).read_bytes() == (temporary / "repeated" / relative).read_bytes(), relative
        checks = temporary / "product-consumers"
        checks.mkdir()
        product = consumers(args.output, supplier, (generated[0] / "adapter-library.json").read_bytes(), (generated[0] / "signature-library.json").read_bytes(), checks, args.source, args.protocol_source)
        fixture_input = temporary / "fixture-input"
        fixture_inputs(generated[0], supplier, args.permission_source, fixture_input, temporary)
        sources, indices, exports = render.render_sources(fixture_input / "exchange.json", fixture_input / "basis.json", supplier)
        adapter_sources, dispatch = adapter_render.emit_all((fixture_input / "adapter-library.json").read_bytes(), (fixture_input / "signature-library.json").read_bytes(), sources, indices, exports, (fixture_input / "exchange.json").read_bytes())
        fixture_output = temporary / "fixture-output"
        for mapping, payloads in ((render.OUTPUTS, sources), (render.ADAPTER_OUTPUTS, adapter_sources)):
            for language, relative in mapping.items():
                target = fixture_output / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(payloads[language])
        original_dispatch = next(line for line in (args.output / render.ADAPTER_OUTPUTS["rust"]).read_text().splitlines() if TEXT_ID in line and "decode:" in line)
        permuted_dispatch = next(line for line in adapter_sources["rust"].splitlines() if TEXT_ID in line and "decode:" in line)
        assert original_dispatch != permuted_dispatch
        fixture_checks = temporary / "fixture-consumers"
        fixture_checks.mkdir()
        fixture = consumers(fixture_output, supplier, (fixture_input / "adapter-library.json").read_bytes(), (fixture_input / "signature-library.json").read_bytes(), fixture_checks, args.source, args.protocol_source)
        render.validate_supplier(supplier, args.necoherence_oid)
        print(json.dumps({"status": "passed", "repeated_generation": {"input_files": 5, "modules": 10, "manifest": "identical"}, "product": product, "node_permutation_with_added_node_and_corpus_permission": fixture, "fixture_dispatch": dispatch}, ensure_ascii=False))


if __name__ == "__main__":
    try:
        main()
    except render.GenerationFailure as failure:
        print(json.dumps({"status": "failed", "operation": failure.operation, "evidence": failure.evidence}, ensure_ascii=False))
        raise SystemExit(1)
