import json
import re

from adapter_render import public_mappings


def native_sdk_bindings(adapter, signature, sources, rust_indices, ts_exports, selection):
    mapping = public_mappings(sources, rust_indices, ts_exports)["rust"]
    noncodec = {row["marker_type"] for row in adapter["permission_sets"]}
    noncodec.update(node["id"] for node in signature["nodes"] if node["shape"]["tag"] == "Opaque")
    indices = {identity: index for index, identity in enumerate(identity for identity in mapping if identity not in noncodec)}
    kinds = {node["id"]: node["shape"]["tag"] for node in signature["nodes"]}
    expected = {row["identity"] for row in selection["operations"]}
    if expected != {row["identity"] for row in adapter["operations"]}:
        raise ValueError("SDK selection differs from generated finite operations")
    names = {}
    used_names = set()
    for op in adapter["operations"]:
        identity = op["identity"]
        name = re.sub(r"(?<!^)(?=[A-Z])", "_", op["identity"].split(".")[-1]).lower()
        if name in used_names:
            name = op["identity"].split(".")[-2] + "_" + name
        used_names.add(name)
        names[identity] = name
    return mapping, kinds, indices, names


def emit_sdk(adapter, signature, sources, rust_indices, ts_exports, selection):
    mapping, kinds, indices, names = native_sdk_bindings(adapter, signature, sources, rust_indices, ts_exports, selection)
    code = 'use crate::{adapter, lexicon, client::{Client, ExecutionContext, OperationInput, InputBody, OperationSelection, TypedOperationResponse, SdkFailure}};\n'
    for op in adapter["operations"]:
        identity = json.dumps(op["identity"])
        name = names[op["identity"]]
        params, body, output = op["params"], op["input"]["type_id"], op["output"]["type_id"]
        arguments = []
        statements = []
        if kinds[params] == "Unit":
            parameters = 'necoherence::exact_json::JsonValue::Obj(Vec::new())'
        else:
            arguments.append(f'parameters: lexicon::{mapping[params]}')
            statements.append(f'let parameters = client.encode_native({identity}, {json.dumps(params)}, &parameters)?;')
            parameters = 'parameters'
        if kinds[body] == "Unit":
            input_body = 'InputBody::Empty'
        elif kinds[body] == "RawBody":
            arguments.extend(["media_type: &str", "bytes: &[u8]"])
            input_body = 'InputBody::Binary { media_type, bytes }'
        else:
            arguments.append(f'body: lexicon::{mapping[body]}')
            statements.append(f'let body = client.encode_native({identity}, {json.dumps(body)}, &body)?;')
            input_body = 'InputBody::Json(body)'
        if kinds[output] == "Unit":
            outtype, project = '()', 'client.project_empty(response)'
        elif kinds[output] == "RawBody":
            outtype, project = 'crate::client::BinaryOutput', 'client.project_binary(response)'
        else:
            outtype, project = f'lexicon::{mapping[output]}', f'client.project(response, adapter::extract_{indices[output]})'
        suffix = ', ' + ', '.join(arguments) if arguments else ''
        code += f'pub fn {name}(client: &Client, execution: &mut ExecutionContext<\'_>{suffix}) -> Result<TypedOperationResponse<{outtype}>, SdkFailure> {{\n'
        code += f'let selection = OperationSelection::Lexicon({identity});\n'
        code += '\n'.join(statements) + '\n'
        code += f'let response = client.execute(selection, OperationInput {{ parameters: {parameters}, body: {input_body} }}, execution)?;\n{project}\n}}\n'
    provider = next(row for row in selection["operations"] if "providerContract" in row)
    provider_output = next(row["type_id"] for row in adapter["values"] if row["identity"] == provider["providerContract"]["output"].split(" (")[0])
    code += f'''pub fn upload_video_bluesky_provider(client: &Client, execution: &mut ExecutionContext<'_>, did: neco_atproto_core::Did, name: String, bytes: &[u8]) -> Result<TypedOperationResponse<lexicon::{mapping[provider_output]}>, SdkFailure> {{
let selection = OperationSelection::BlueskyVideoUpload;
let parameters = necoherence::exact_json::JsonValue::Obj(vec![("did".into(), necoherence::exact_json::JsonValue::Str(did.as_str().into())), ("name".into(), necoherence::exact_json::JsonValue::Str(name))]);
let response = client.execute(selection, OperationInput {{ parameters, body: InputBody::Binary {{ media_type: "video/mp4", bytes }} }}, execution)?;
client.project(response, adapter::extract_{indices[provider_output]})
}}
'''
    policy = 'pub const POLICY_JSON: &str = ' + json.dumps(json.dumps({"operations": selection["operations"]}, separators=(",", ":")), ensure_ascii=False) + ';\n'
    return code, policy
