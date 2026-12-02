from __future__ import annotations

import ast
import json
import re
from .public_operations import (
    descriptors, gleam_descriptor, gleam_operations, java_public_names,
    java_operations, python_operations, rust_descriptor, rust_operations,
    typescript_operations,
)
from .profile_operations import GLEAM_PROFILE, gleam_generation, java_profile, python_profile, rust_profile, typescript_profile


def text(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def gleam_quote(value: str) -> str:
    escapes = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + ''.join(escapes.get(c, f"\\u{{{ord(c):x}}}" if ord(c) < 32 or ord(c) == 127 else c) for c in value) + '"'


def public_mappings(sources: dict[str, str], rust_indices: dict[int, str], ts_exports: dict[str, str]) -> dict[str, dict[str, str]]:
    mappings: dict[str, dict[str, str]] = {"typescript": ts_exports}
    for node in ast.parse(sources["python"]).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "TYPE_NAMES" for t in node.targets):
            mappings["python"] = ast.literal_eval(node.value)
    declarations = sources["rust"].split("pub const SIGNATURE_GENERATION_DOCUMENT:", 1)[0]
    names = [name for name in re.findall(r'\bpub (?:struct|enum|type) (\w+)', declarations) if name not in ("Checked", "Context", "DefaultDecoded")]
    if len(names) != len(rust_indices) or len(set(names)) != len(names):
        raise ValueError("Rust public type declarations do not match admitted type identities")
    mappings["rust"] = {rust_indices[index]: name for index, name in enumerate(names)}
    mappings["gleam"] = {json.loads(identity): function for function, identity in re.findall(r'pub const ref_(\w+): types.TypeRef = types.TypeRef\(types.SourceRef\([^\n]*\), ("(?:[^"\\]|\\.)*"), \[', sources["gleam"])}
    mappings["java"] = java_public_names(sources["java"])
    for language, mapping in mappings.items():
        if not mapping:
            raise ValueError(f"{language} renderer public codec mapping is empty")
    return mappings


def emit_python(adapter_bytes: bytes, signature: dict, codec_ids: list[str], noncodec: dict[str, str]) -> str:
    metadata = {k: signature[k] for k in ("groups", "annotations", "definitions")}
    return '''from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Callable, Literal, TypedDict
from necoherence.signature_values import decode_wire_json, encode_wire_json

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

''' + python_operations(signature) + f'ADAPTER_JSON = {adapter_bytes.decode()!r}\nLIBRARY = json.loads(ADAPTER_JSON)\nSIGNATURE_METADATA = json.loads({text(metadata)!r})\nNON_CODECS = {noncodec!r}\nCODECS = {{identity: ValueCodec(identity, *lexicon.CODECS[identity], getattr(lexicon, "decode_with_defaults_" + lexicon.TYPE_NAMES[identity]), TYPE_DESCRIPTORS[identity]) for identity in {tuple(codec_ids)!r}}}\n' + '''SCHEMA: str = LIBRARY["schema"]
IDENTITY: str = LIBRARY["identity"]
REVISION: str = LIBRARY["revision"]
SOURCES: tuple[SourceIdentity, ...] = tuple(LIBRARY["sources"])
DEFINITIONS = {item["identity"]: item for item in LIBRARY["definitions"]}
OPERATIONS: dict[str, Operation] = {item["identity"]: item for item in LIBRARY["operations"]}
SUBSCRIPTIONS: dict[str, Subscription] = {item["identity"]: item for item in LIBRARY["subscriptions"]}
PERMISSION_SETS: dict[str, PermissionSet] = {item["identity"]: item for item in LIBRARY["permission_sets"]}
GROUPS = {item["id"]: item for item in SIGNATURE_METADATA["groups"]}
ANNOTATIONS = tuple(SIGNATURE_METADATA["annotations"])
AUTH_BASIS = {identity: item["auth_basis"] for table in (OPERATIONS, SUBSCRIPTIONS) for identity, item in table.items()}
EXTERNAL_CATALOG = LIBRARY["external"]
UNSUPPORTED_ATTRIBUTES = tuple(LIBRARY["unsupported_attributes"])
SEMANTIC_ISSUES = tuple(LIBRARY["semantic_issues"])
CONSTRAINTS = tuple(LIBRARY["constraints"])
DEFINITION_TYPE_IDS = {item["id"]: tuple([item["shape"]["value"]]) if item["shape"]["tag"] in ("Value", "Message") else tuple(port["contract"]["type_id"] for port in item["shape"]["value"]["inputs"]) + tuple(port["contract"]["type_id"] for outcome in item["shape"]["value"]["outcomes"] for port in outcome["value_ports"]) if item["shape"]["tag"] == "Operation" else () for item in SIGNATURE_METADATA["definitions"]}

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
'''


def emit_typescript(adapter_bytes: bytes, signature: dict, mapping: dict[str, str], noncodec: dict[str, str]) -> str:
    metadata = {k: signature[k] for k in ("groups", "annotations", "definitions")}
    return '''import * as lexicon from "./lexicon.js";
import { semanticSignatures as S, semanticValues as V } from "necoherence";

export interface SourceIdentity { readonly repository: string; readonly revision: string; readonly path: string; readonly content_digest: string; }
export interface Origin { readonly source: SourceIdentity; readonly locator: readonly string[]; }
export interface AuthBasis { readonly status: "required" | "optional" | "none"; readonly owner: string; readonly evidence: string; readonly origins: readonly Origin[]; }
export interface Body { readonly type_id: string; readonly encoding: string | null; }
export interface DeclaredError { readonly name: string; readonly outcome_id: string; readonly type_id: string; readonly source: Origin; }
export interface Operation { readonly identity: string; readonly kind: "query" | "procedure"; readonly effect_class: string; readonly method: string; readonly path: string; readonly params: string; readonly input: Body; readonly output: Body; readonly declared_errors: readonly DeclaredError[]; readonly source: Origin; readonly auth_basis: AuthBasis; readonly external_outcomes: readonly string[]; }
export interface Subscription { readonly identity: string; readonly method: string; readonly path: string; readonly params: string; readonly message: Body; readonly declared_errors: readonly DeclaredError[]; readonly source: Origin; readonly auth_basis: AuthBasis; }
export type UnderstoodPermission = { readonly resource: "repo"; readonly collections: readonly string[]; readonly actions: readonly ("create" | "update" | "delete")[] } | { readonly resource: "rpc"; readonly methods: readonly string[]; readonly audience: { readonly kind: "any" | "inherit" } | { readonly kind: "service"; readonly value: string } };
export interface PermissionInterpretation { readonly status: "understood" | "pending" | "ignored" | "declared-data"; readonly reason: { readonly reason: string; readonly detail?: unknown }; readonly declaration: unknown; readonly unknown: Readonly<Record<string, unknown>>; readonly understood: UnderstoodPermission | null; }
export interface PermissionSet { readonly identity: string; readonly marker_type: string; readonly permissions: readonly PermissionInterpretation[]; }
export interface Declaration { readonly identity: string; readonly kind: string; readonly group: string; readonly source: Origin; readonly semantic_status: string; readonly unsupported_attributes: readonly unknown[]; readonly issues: readonly unknown[]; }
export interface AdapterLibrary { readonly schema: string; readonly identity: string; readonly revision: string; readonly sources: readonly SourceIdentity[]; readonly definitions: readonly Declaration[]; readonly values: readonly { readonly identity: string; readonly type_id: string; readonly kind: string }[]; readonly records: readonly unknown[]; readonly tokens: readonly unknown[]; readonly operations: readonly Operation[]; readonly subscriptions: readonly Subscription[]; readonly permission_sets: readonly PermissionSet[]; readonly unsupported_attributes: readonly unknown[]; readonly semantic_issues: readonly unknown[]; readonly constraints: readonly unknown[]; readonly external: { readonly schema: string; readonly sources: readonly SourceIdentity[]; readonly conditions: readonly unknown[]; readonly bindings: readonly unknown[] }; }
''' + typescript_operations(signature) + f'export const ADAPTER_JSON = {quoted(adapter_bytes.decode())};\nexport const library: AdapterLibrary = JSON.parse(ADAPTER_JSON) as AdapterLibrary;\nconst metadata = {text(metadata)} as unknown as {{ groups: readonly S.DefinitionGroup[]; annotations: readonly S.Annotation[]; definitions: readonly S.SignatureDefinition[] }};\n' + 'export const CODECS: ReadonlyMap<string, Codec> = new Map<string, Codec>([\n' + ''.join(f'  [{quoted(identity)}, new Codec({quoted(identity)}, lexicon.{name}, typeDescriptors[{quoted(identity)}]!)],\n' for identity, name in mapping.items() if identity not in noncodec) + ']);\n' + f'export const NON_CODECS: ReadonlyMap<string, string> = new Map({text(list(noncodec.items()))});\n' + '''export const schema = library.schema;
export const identity = library.identity;
export const revision = library.revision;
export const sources = library.sources;
export const definitions = new Map(library.definitions.map(item => [item.identity, item]));
export const operations = new Map(library.operations.map(item => [item.identity, item]));
export const subscriptions = new Map(library.subscriptions.map(item => [item.identity, item]));
export const permissionSets = new Map(library.permission_sets.map(item => [item.identity, item]));
export const groups = new Map(metadata.groups.map(item => [item.id, item]));
export const annotations = metadata.annotations;
export const authBasis = new Map([...library.operations, ...library.subscriptions].map(item => [item.identity, item.auth_basis]));
export const externalCatalog = library.external;
export const unsupportedAttributes = library.unsupported_attributes;
export const semanticIssues = library.semantic_issues;
export const constraints = library.constraints;
export type CodecLookup = { readonly tag: "Codec"; readonly codec: Codec } | { readonly tag: "NonCodec"; readonly reason: string } | { readonly tag: "UnknownType"; readonly typeId: string };
export function codec(typeId: string): CodecLookup {
  const found = CODECS.get(typeId);
  if (found) return { tag: "Codec", codec: found };
  const reason = NON_CODECS.get(typeId);
  return reason ? { tag: "NonCodec", reason } : { tag: "UnknownType", typeId };
}
export function operation(identity: string): Operation | undefined { return operations.get(identity); }
export function subscription(identity: string): Subscription | undefined { return subscriptions.get(identity); }
export function permissionSet(identity: string): PermissionSet | undefined { return permissionSets.get(identity); }
export function annotationsFor(target: S.AnnotationTarget): readonly S.Annotation[] { return annotations.filter(item => S.signatureCanonicalJson(item.target) === S.signatureCanonicalJson(target)); }
export function definitionTypeIds(identity: string): readonly string[] {
  const shape = metadata.definitions.find(item => item.id === identity)?.shape;
  if (!shape || shape.tag === "Symbol") return [];
  if (shape.tag === "Value" || shape.tag === "Message") return [shape.value];
  if (shape.tag === "Operation") return [...shape.value.inputs.map(port => port.contract.type_id), ...shape.value.outcomes.flatMap(outcome => outcome.value_ports.map(port => port.contract.type_id))];
  return [];
}
'''


def emit_rust(adapter_bytes: bytes, signature: dict, mapping: dict[str, str], noncodec: dict[str, str]) -> str:
    metadata = {k: signature[k] for k in ("groups", "annotations", "definitions")}
    source = '''use crate::lexicon;
use serde::Deserialize;
use serde_json::Value;
use necoherence::semantic_codegen_runtime as rt;
pub use necoherence::semantic_codegen_runtime::RuntimeFailure;
pub struct Context { generation: necoherence::signature_admission::CheckedSignatureGeneration }
impl Context {
    pub fn graph(&self) -> &necoherence::semantic_types::SemanticGraph { self.generation.graph() }
    fn wire_context(&self) -> lexicon::Context<'_> { lexicon::Context::new(&self.generation) }
    fn reference(&self, type_id: &str) -> Result<&necoherence::semantic_types::TypeRef, RuntimeFailure> {
        self.graph().nodes.iter().find(|node| node.reference.definition_name.as_ref() == type_id).map(|node| &node.reference).ok_or_else(|| rt::representation(format!("UnknownType: {type_id}")))
    }
}
fn decode_native<T: lexicon::WireValue>(context: &Context, type_id: &str, wire: &str) -> Result<T, RuntimeFailure> {
    lexicon::decode(&context.wire_context(), context.reference(type_id)?, wire)
}
fn decode_defaulted<T: lexicon::WireValue>(context: &Context, type_id: &str, wire: &str) -> Result<(T, Vec<necoherence::semantic_validation::DefaultApplication>), RuntimeFailure> {
    let decoded = lexicon::decode_with_defaults::<T>(&context.wire_context(), context.reference(type_id)?, wire)?;
    let applications = decoded.applications().to_vec();
    Ok((decoded.into_value(), applications))
}
pub fn encode_native<T: lexicon::WireValue>(context: &Context, type_id: &str, value: &T) -> Result<String, RuntimeFailure> {
    let wire = value.write_wire(&context.wire_context())?;
    let mut validator = necoherence::semantic_validation::PreparedValidator::new(context.graph(), necoherence::semantic_validation::FormatWorkspace::empty());
    match validator.accepts_value(context.reference(type_id)?, &wire) {
        necoherence::semantic_types::ValueDecision::Accepted => rt::encode_json(&wire),
        necoherence::semantic_types::ValueDecision::Rejected(failure) => Err(RuntimeFailure::Validation(necoherence::semantic_validation::ValidationFailure::Value(failure))),
        necoherence::semantic_types::ValueDecision::Unresolved(obligations) => Err(RuntimeFailure::Validation(necoherence::semantic_validation::ValidationFailure::Unresolved(obligations))),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SourceIdentity { pub repository: String, pub revision: String, pub path: String, pub content_digest: String }
#[derive(Debug, Clone, Deserialize)]
pub struct Origin { pub source: SourceIdentity, pub locator: Vec<String> }
#[derive(Debug, Clone, Deserialize)]
pub struct AuthBasis { pub status: String, pub owner: String, pub evidence: String, pub origins: Vec<Origin> }
#[derive(Debug, Clone, Deserialize)]
pub struct Body { pub type_id: String, pub encoding: Option<String> }
#[derive(Debug, Clone, Deserialize)]
pub struct DeclaredError { pub name: String, pub outcome_id: String, pub type_id: String, pub source: Origin }
#[derive(Debug, Clone, Deserialize)]
pub struct Operation { pub identity: String, pub kind: String, pub effect_class: String, pub method: String, pub path: String, pub params: String, pub input: Body, pub output: Body, pub declared_errors: Vec<DeclaredError>, pub source: Origin, pub auth_basis: AuthBasis, pub external_outcomes: Vec<String> }
#[derive(Debug, Clone, Deserialize)]
pub struct Subscription { pub identity: String, pub method: String, pub path: String, pub params: String, pub message: Body, pub declared_errors: Vec<DeclaredError>, pub source: Origin, pub auth_basis: AuthBasis }
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionInterpretation { pub status: String, pub reason: Value, pub declaration: Value, pub unknown: std::collections::BTreeMap<String, Value>, pub understood: Option<Value> }
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionSet { pub identity: String, pub marker_type: String, pub permissions: Vec<PermissionInterpretation> }
#[derive(Debug, Clone, Deserialize)]
pub struct Declaration { pub identity: String, pub kind: String, pub group: String, pub source: Origin, pub semantic_status: String, pub unsupported_attributes: Vec<Value>, pub issues: Vec<Value> }
#[derive(Debug, Clone, Deserialize)]
pub struct ExternalCatalog { pub schema: String, pub sources: Vec<SourceIdentity>, pub conditions: Vec<Value>, pub bindings: Vec<Value> }
#[derive(Debug, Clone, Deserialize)]
pub struct AdapterLibrary { pub schema: String, pub identity: String, pub revision: String, pub sources: Vec<SourceIdentity>, pub definitions: Vec<Declaration>, pub values: Vec<Value>, pub records: Vec<Value>, pub tokens: Vec<Value>, pub operations: Vec<Operation>, pub subscriptions: Vec<Subscription>, pub permission_sets: Vec<PermissionSet>, pub unsupported_attributes: Vec<Value>, pub semantic_issues: Vec<Value>, pub constraints: Vec<Value>, pub external: ExternalCatalog }
impl AdapterLibrary {
    pub fn operation(&self, identity: &str) -> Option<&Operation> { self.operations.iter().find(|item| item.identity == identity) }
    pub fn subscription(&self, identity: &str) -> Option<&Subscription> { self.subscriptions.iter().find(|item| item.identity == identity) }
    pub fn permission_set(&self, identity: &str) -> Option<&PermissionSet> { self.permission_sets.iter().find(|item| item.identity == identity) }
    pub fn declaration(&self, identity: &str) -> Option<&Declaration> { self.definitions.iter().find(|item| item.identity == identity) }
}
''' + rust_operations(signature) + f'pub const ADAPTER_JSON: &str = {quoted(adapter_bytes.decode())};\npub const SIGNATURE_METADATA_JSON: &str = {quoted(text(metadata))};\n' + '''pub fn library() -> Result<AdapterLibrary, serde_json::Error> { serde_json::from_str(ADAPTER_JSON) }
#[derive(Debug, Clone, Deserialize)]
pub struct SignatureMetadata { pub groups: Vec<Value>, pub annotations: Vec<Value>, pub definitions: Vec<Value> }
pub fn signature_metadata() -> Result<SignatureMetadata, serde_json::Error> { serde_json::from_str(SIGNATURE_METADATA_JSON) }
impl SignatureMetadata {
    pub fn group(&self, identity: &str) -> Option<&Value> { self.groups.iter().find(|item| item["id"].as_str() == Some(identity)) }
    pub fn annotations_for<'a>(&'a self, target: &'a Value) -> impl Iterator<Item = &'a Value> { self.annotations.iter().filter(move |item| &item["target"] == target) }
    pub fn definition_type_ids(&self, identity: &str) -> Vec<&str> {
        let Some(item) = self.definitions.iter().find(|item| item["id"].as_str() == Some(identity)) else { return Vec::new() };
        let shape = &item["shape"];
        match shape["tag"].as_str() {
            Some("Value" | "Message") => shape["value"].as_str().into_iter().collect(),
            Some("Operation") => shape["value"]["inputs"].as_array().into_iter().flatten().chain(shape["value"]["outcomes"].as_array().into_iter().flatten().flat_map(|outcome| outcome["value_ports"].as_array().into_iter().flatten())).filter_map(|port| port["contract"]["type_id"].as_str()).collect(),
            _ => Vec::new(),
        }
    }
}
pub struct DecodedValue { type_id: &'static str, value: NativeValue, applications: Vec<necoherence::semantic_validation::DefaultApplication> }
impl std::fmt::Debug for DecodedValue { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("DecodedValue").field("type_id", &self.type_id).finish() } }
impl DecodedValue {
    pub fn type_id(&self) -> &'static str { self.type_id }
    pub fn applications(&self) -> &[necoherence::semantic_validation::DefaultApplication] { &self.applications }
}
pub struct Codec { pub type_id: &'static str, descriptor: TypeDescriptor, decode: fn(&Context, &str) -> Result<DecodedValue, RuntimeFailure>, decode_with_defaults: fn(&Context, &str) -> Result<DecodedValue, RuntimeFailure> }
impl Codec {
    pub fn descriptor(&self) -> TypeDescriptor { self.descriptor }
    pub fn field_names(&self) -> &'static [&'static str] { self.descriptor.field_names }
    pub fn decode(&self, context: &Context, wire: &str) -> Result<DecodedValue, RuntimeFailure> { (self.decode)(context, wire) }
    pub fn decode_with_defaults(&self, context: &Context, wire: &str) -> Result<DecodedValue, RuntimeFailure> { (self.decode_with_defaults)(context, wire) }
    pub fn encode(&self, context: &Context, value: DecodedValue) -> Result<String, RuntimeFailure> {
        if value.type_id != self.type_id { return Err(rt::representation("codec TypeId mismatch")); }
        value.encode(context)
    }
}
pub enum CodecLookup { Codec(Codec), NonCodec(&'static str), UnknownType }
enum NativeValue {
'''
    rows = [(identity, name) for identity, name in mapping.items() if identity not in noncodec]
    source += ''.join(f'    C{i}(lexicon::{name}),\n' for i, (_, name) in enumerate(rows))
    source += '}\nimpl DecodedValue {\n    fn encode(self, context: &Context) -> Result<String, RuntimeFailure> { match self.value {\n'
    source += ''.join(f'        NativeValue::C{i}(value) => encode_native(context, self.type_id, &value),\n' for i, _ in enumerate(rows))
    source += '} } }\n'
    for i, (identity, name) in enumerate(rows):
        source += f'pub fn extract_{i}(decoded: DecodedValue) -> Result<lexicon::{name}, RuntimeFailure> {{ match decoded.value {{ NativeValue::C{i}(value) if decoded.type_id == {quoted(identity)} => Ok(value), _ => Err(rt::representation("native TypeId mismatch")) }} }}\n'
    source += 'pub fn codec(type_id: &str) -> CodecLookup { match type_id {\n'
    type_descriptors = descriptors(signature)
    source += ''.join(f'    {quoted(identity)} => CodecLookup::Codec(Codec {{ type_id: {quoted(identity)}, descriptor: {rust_descriptor(type_descriptors[identity])}, decode: |context, wire| Ok(DecodedValue {{ type_id: {quoted(identity)}, value: NativeValue::C{i}(decode_native::<lexicon::{name}>(context, {quoted(identity)}, wire)?), applications: Vec::new() }}), decode_with_defaults: |context, wire| {{ let (value, applications) = decode_defaulted::<lexicon::{name}>(context, {quoted(identity)}, wire)?; Ok(DecodedValue {{ type_id: {quoted(identity)}, value: NativeValue::C{i}(value), applications }}) }} }}),\n' for i, (identity, name) in enumerate(rows))
    source += ''.join(f'    {quoted(identity)} => CodecLookup::NonCodec({quoted(reason)}),\n' for identity, reason in noncodec.items())
    source += '    _ => CodecLookup::UnknownType,\n} }\n'
    source += 'pub const TYPE_IDS: &[&str] = &[\n' + ''.join(f'    {quoted(n["id"])},\n' for n in signature['nodes']) + '];\n'
    return source


def java_chunks(value: str, function: str) -> str:
    pieces = [value[i:i + 6000] for i in range(0, len(value), 6000)]
    return f'    public static String {function}() {{ return String.join("", new String[] {{\n' + ',\n'.join('        ' + quoted(piece) for piece in pieces) + '\n    }); }\n'


def emit_java(adapter_bytes: bytes, signature: dict, mapping: dict[str, str], noncodec: dict[str, str]) -> str:
    metadata = {k: signature[k] for k in ("groups", "annotations", "definitions")}
    return '''package neco.atproto.adapter;

import java.util.*;
import neco.atproto.lexicon.Lexicon;
import necoherence.semantic.TypeSignatures;
import static necoherence.semantic.SemanticValues.*;

public final class Adapter {
    private Adapter() {}
''' + java_operations(signature, mapping, noncodec) + java_chunks(adapter_bytes.decode(), 'adapterJson') + java_chunks(text(metadata), 'signatureMetadataJson') + '''    private static WireValue parse(String text) { try { return TypeSignatures.parseWire(text); } catch (Exception failure) { throw new IllegalArgumentException("embedded adapter JSON", failure); } }
    public static final WireValue LIBRARY = parse(adapterJson());
    private static final WireValue METADATA = parse(signatureMetadataJson());
    public static final String SCHEMA = string(LIBRARY, "schema");
    public static final String IDENTITY = string(LIBRARY, "identity");
    public static final String REVISION = string(LIBRARY, "revision");
    public static WireValue field(WireValue value, String name) { if (value instanceof ObjectValue object) return object.members().stream().filter(item -> item.key().equals(name)).map(Member::value).findFirst().orElseThrow(() -> new IllegalArgumentException("missing field: " + name)); throw new IllegalArgumentException("expected object"); }
    public static String string(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof StringValue string) return string.value(); throw new IllegalArgumentException("expected string: " + name); }
    public static List<WireValue> items(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof ArrayValue array) return array.items(); throw new IllegalArgumentException("expected array: " + name); }
    private static Optional<WireValue> lookup(List<WireValue> items, String key, String identity) { return items.stream().filter(item -> string(item,key).equals(identity)).findFirst(); }
    public record Body(String typeId, Optional<String> encoding) { static Body from(WireValue value) { WireValue encoding = field(value,"encoding"); return new Body(string(value,"type_id"), encoding instanceof StringValue item ? Optional.of(item.value()) : Optional.empty()); } }
    public record AuthBasis(String status, String owner, String evidence, List<WireValue> origins) { static AuthBasis from(WireValue value) { return new AuthBasis(string(value,"status"),string(value,"owner"),string(value,"evidence"),items(value,"origins")); } }
    public record Operation(String identity, String kind, String method, String path, String params, Body input, Body output, List<WireValue> declaredErrors, WireValue source, AuthBasis authBasis, List<WireValue> externalOutcomes) { static Operation from(WireValue value) { return new Operation(string(value,"identity"),string(value,"kind"),string(value,"method"),string(value,"path"),string(value,"params"),Body.from(field(value,"input")),Body.from(field(value,"output")),items(value,"declared_errors"),field(value,"source"),AuthBasis.from(field(value,"auth_basis")),items(value,"external_outcomes")); } }
    public record Subscription(String identity, String method, String path, String params, Body message, List<WireValue> declaredErrors, WireValue source, AuthBasis authBasis) { static Subscription from(WireValue value) { return new Subscription(string(value,"identity"),string(value,"method"),string(value,"path"),string(value,"params"),Body.from(field(value,"message")),items(value,"declared_errors"),field(value,"source"),AuthBasis.from(field(value,"auth_basis"))); } }
    public record PermissionInterpretation(String status, WireValue reason, WireValue declaration, WireValue unknown, WireValue understood) { static PermissionInterpretation from(WireValue value) { return new PermissionInterpretation(string(value,"status"),field(value,"reason"),field(value,"declaration"),field(value,"unknown"),field(value,"understood")); } }
    public record PermissionSet(String identity, String markerType, List<PermissionInterpretation> permissions) { static PermissionSet from(WireValue value) { return new PermissionSet(string(value,"identity"),string(value,"marker_type"),items(value,"permissions").stream().map(PermissionInterpretation::from).toList()); } }
    public static final List<WireValue> SOURCES = items(LIBRARY,"sources");
    public static final List<WireValue> DEFINITIONS = items(LIBRARY,"definitions");
    public static final List<Operation> OPERATIONS = items(LIBRARY,"operations").stream().map(Operation::from).toList();
    public static final List<Subscription> SUBSCRIPTIONS = items(LIBRARY,"subscriptions").stream().map(Subscription::from).toList();
    public static final List<PermissionSet> PERMISSION_SETS = items(LIBRARY,"permission_sets").stream().map(PermissionSet::from).toList();
    public static final WireValue EXTERNAL_CATALOG = field(LIBRARY,"external");
    public static final List<WireValue> UNSUPPORTED_ATTRIBUTES = items(LIBRARY,"unsupported_attributes");
    public static final List<WireValue> SEMANTIC_ISSUES = items(LIBRARY,"semantic_issues");
    public static final List<WireValue> CONSTRAINTS = items(LIBRARY,"constraints");
    public static final List<WireValue> GROUPS = items(METADATA,"groups");
    public static final List<WireValue> ANNOTATIONS = items(METADATA,"annotations");
    public static Optional<Operation> operation(String identity) { return OPERATIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<Subscription> subscription(String identity) { return SUBSCRIPTIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<PermissionSet> permissionSet(String identity) { return PERMISSION_SETS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<WireValue> declaration(String identity) { return lookup(DEFINITIONS,"identity",identity); }
    public static Optional<WireValue> group(String identity) { return lookup(GROUPS,"id",identity); }
    public static List<WireValue> annotationsFor(WireValue target) { return ANNOTATIONS.stream().filter(item -> field(item,"target").equals(target)).toList(); }
    public static List<String> definitionTypeIds(String identity) {
        Optional<WireValue> definition = lookup(items(METADATA,"definitions"),"id",identity);
        if (definition.isEmpty()) return List.of();
        WireValue shape = field(definition.get(),"shape"); String tag = string(shape,"tag");
        if (tag.equals("Value") || tag.equals("Message")) return List.of(string(shape,"value"));
        if (!tag.equals("Operation")) return List.of();
        WireValue operation = field(shape,"value"); List<String> result = new ArrayList<>();
        for(WireValue port:items(operation,"inputs")) result.add(string(field(port,"contract"),"type_id"));
        for(WireValue outcome:items(operation,"outcomes")) for(WireValue port:items(outcome,"value_ports")) result.add(string(field(port,"contract"),"type_id"));
        return List.copyOf(result);
    }
    public sealed interface CodecLookup permits ValueCodec, NonCodec, UnknownType {}
    public record ValueCodec(String typeId, Lexicon.Codec<?> codec, Lexicon.Decoder<?> defaultDecoder, TypeDescriptor descriptor) implements CodecLookup {
        public Object decode(String wire) throws ValueRejection { return codec.decoder().decode(wire); }
        public Object decode_with_defaults(String wire) throws ValueRejection { return defaultDecoder.decode(wire); }
        public String encode(Object value) throws ValueRejection { return encodeValue(typeId,codec,value); }
    }
    @SuppressWarnings("unchecked")
    private static <T> String encodeValue(String typeId, Lexicon.Codec<T> codec, Object value) throws ValueRejection {
        try { return codec.encoder().encode((T)value); }
        catch(ClassCastException failure) { throw new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),SimpleValueCondition.INVALID_DATA_MODEL,List.of(),new NullSlot<>()); }
    }
    public record NonCodec(String typeId, String reason) implements CodecLookup {}
    public record UnknownType(String typeId) implements CodecLookup {}
    public static final Map<String,Lexicon.Codec<?>> CODECS = codecMap();
    private static Map<String,Lexicon.Codec<?>> codecMap() { Map<String,Lexicon.Codec<?>> values = new LinkedHashMap<>();
''' + ''.join(f'        values.put({quoted(identity)},Objects.requireNonNull(Lexicon.CODECS.get({quoted(identity)})));\n' for identity in sorted(mapping) if identity not in noncodec) + '''        return Collections.unmodifiableMap(values);
    }
    public static final Map<String,String> NON_CODECS = Map.ofEntries(
''' + ',\n'.join(f'        Map.entry({quoted(identity)},{quoted(reason)})' for identity, reason in noncodec.items()) + ''');
    public static CodecLookup codec(String typeId) { Lexicon.Codec<?> found = CODECS.get(typeId); if(found != null) return new ValueCodec(typeId,found,found.defaultDecoder(),TYPE_DESCRIPTORS.get(typeId)); String reason = NON_CODECS.get(typeId); return reason == null ? new UnknownType(typeId) : new NonCodec(typeId,reason); }
}
'''


def emit_gleam(adapter_bytes: bytes, signature: dict, mapping: dict[str, str], noncodec: dict[str, str], native_types: dict[str, str]) -> str:
    metadata = {k: signature[k] for k in ("groups", "annotations", "definitions")}
    rows = [(identity, function) for identity, function in mapping.items() if identity not in noncodec]
    source = '''import gleam/list
import gleam/result
import gleam/string
import gleam/option.{type Option, None, Some}
import neco_atproto/lexicon
import necoherence/exact_json as json
import necoherence/semantic_generation_values as values
import necoherence/semantic_signatures as signatures
import necoherence/semantic_validation as validation
import necoherence/semantic_generation_runtime as runtime

''' + gleam_operations(signature) + f'pub const adapter_json: String = {gleam_quote(adapter_bytes.decode())}\npub const signature_metadata_json: String = {gleam_quote(text(metadata))}\n' + '''pub type Library { Library(value: json.JsonValue, metadata: json.JsonValue) }
pub fn initialize() -> Result(Library, signatures.Failure) {
  use value <- result.try(result.map_error(values.parse_wire(adapter_json), signatures.Json))
  use metadata <- result.try(result.map_error(values.parse_wire(signature_metadata_json), signatures.Json))
  Ok(Library(value, metadata))
}
pub fn field(value: json.JsonValue, name: String) -> Result(json.JsonValue, signatures.Failure) { signatures.field(value, name) }
pub fn text(value: json.JsonValue, name: String) -> Result(String, signatures.Failure) {
  use item <- result.try(field(value, name))
  case item { json.JsonValueStr(value) -> Ok(value) _ -> Error(signatures.syntax("string field: " <> name)) }
}
pub fn items(value: json.JsonValue, name: String) -> Result(List(json.JsonValue), signatures.Failure) {
  use item <- result.try(field(value, name))
  case item { json.JsonValueArr(value) -> Ok(value) _ -> Error(signatures.syntax("array field: " <> name)) }
}
pub fn schema(library: Library) -> Result(String, signatures.Failure) { text(library.value, "schema") }
pub fn identity(library: Library) -> Result(String, signatures.Failure) { text(library.value, "identity") }
pub fn revision(library: Library) -> Result(String, signatures.Failure) { text(library.value, "revision") }
pub fn sources(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "sources") }
pub fn definitions(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "definitions") }
pub fn operations(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "operations") }
pub fn subscriptions(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "subscriptions") }
pub fn permission_sets(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "permission_sets") }
pub fn external_catalog(library: Library) -> Result(json.JsonValue, signatures.Failure) { field(library.value, "external") }
pub fn unsupported_attributes(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "unsupported_attributes") }
pub fn semantic_issues(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "semantic_issues") }
pub fn constraints(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.value, "constraints") }
pub fn groups(library: Library) -> Result(List(json.JsonValue), signatures.Failure) { items(library.metadata, "groups") }
pub fn annotations_for(library: Library, target: json.JsonValue) -> Result(List(json.JsonValue), signatures.Failure) {
  use annotations <- result.try(items(library.metadata, "annotations"))
  Ok(list.filter(annotations, fn(item) { field(item, "target") == Ok(target) }))
}
fn lookup(items: List(json.JsonValue), key: String, identity: String) -> Option(json.JsonValue) {
  case list.find(items, fn(item) { text(item, key) == Ok(identity) }) { Ok(item) -> Some(item) Error(_) -> None }
}
pub fn declaration(library: Library, identity: String) -> Result(Option(json.JsonValue), signatures.Failure) { result.map(definitions(library), fn(items) { lookup(items, "identity", identity) }) }
pub fn group(library: Library, identity: String) -> Result(Option(json.JsonValue), signatures.Failure) { result.map(groups(library), fn(items) { lookup(items, "id", identity) }) }
pub type Body { Body(type_id: String, encoding: Option(String)) }
fn body(value: json.JsonValue) -> Result(Body, signatures.Failure) {
  use type_id <- result.try(text(value, "type_id"))
  use encoding <- result.try(field(value, "encoding"))
  case encoding { json.JsonValueNull -> Ok(Body(type_id, None)) json.JsonValueStr(value) -> Ok(Body(type_id, Some(value))) _ -> Error(signatures.syntax("body encoding")) }
}
pub type AuthBasis { AuthBasis(status: String, owner: String, evidence: String, origins: List(json.JsonValue)) }
fn auth_basis(value: json.JsonValue) -> Result(AuthBasis, signatures.Failure) {
  use status <- result.try(text(value, "status"))
  use owner <- result.try(text(value, "owner"))
  use evidence <- result.try(text(value, "evidence"))
  use origins <- result.try(items(value, "origins"))
  Ok(AuthBasis(status, owner, evidence, origins))
}
pub type Operation { Operation(identity: String, kind: String, method: String, path: String, params: String, input: Body, output: Body, auth_basis: AuthBasis, declaration: json.JsonValue) }
fn operation_value(value: json.JsonValue) -> Result(Operation, signatures.Failure) {
  use identity <- result.try(text(value, "identity"))
  use kind <- result.try(text(value, "kind"))
  use method <- result.try(text(value, "method"))
  use path <- result.try(text(value, "path"))
  use params <- result.try(text(value, "params"))
  use input <- result.try(result.try(field(value, "input"), body))
  use output <- result.try(result.try(field(value, "output"), body))
  use auth <- result.try(result.try(field(value, "auth_basis"), auth_basis))
  Ok(Operation(identity, kind, method, path, params, input, output, auth, value))
}
pub fn operation(library: Library, identity: String) -> Result(Option(Operation), signatures.Failure) {
  use all <- result.try(operations(library))
  case lookup(all, "identity", identity) { None -> Ok(None) Some(value) -> result.map(operation_value(value), Some) }
}
pub type Subscription { Subscription(identity: String, params: String, message: Body, auth_basis: AuthBasis, declaration: json.JsonValue) }
pub fn subscription(library: Library, identity: String) -> Result(Option(Subscription), signatures.Failure) {
  use all <- result.try(subscriptions(library))
  case lookup(all, "identity", identity) {
    None -> Ok(None)
    Some(value) -> {
      use params <- result.try(text(value, "params"))
      use message <- result.try(result.try(field(value, "message"), body))
      use auth <- result.try(result.try(field(value, "auth_basis"), auth_basis))
      Ok(Some(Subscription(identity, params, message, auth, value)))
    }
  }
}
pub type PermissionInterpretation { PermissionInterpretation(status: String, reason: json.JsonValue, declaration: json.JsonValue, unknown: json.JsonValue, understood: json.JsonValue) }
fn permission(value: json.JsonValue) -> Result(PermissionInterpretation, signatures.Failure) {
  use status <- result.try(text(value, "status"))
  use reason <- result.try(field(value, "reason"))
  use declaration <- result.try(field(value, "declaration"))
  use unknown <- result.try(field(value, "unknown"))
  use understood <- result.try(field(value, "understood"))
  Ok(PermissionInterpretation(status, reason, declaration, unknown, understood))
}
pub type PermissionSet { PermissionSet(identity: String, marker_type: String, permissions: List(PermissionInterpretation)) }
pub fn permission_set(library: Library, identity: String) -> Result(Option(PermissionSet), signatures.Failure) {
  use all <- result.try(permission_sets(library))
  case lookup(all, "identity", identity) {
    None -> Ok(None)
    Some(value) -> {
      use marker <- result.try(text(value, "marker_type"))
      use permissions <- result.try(items(value, "permissions"))
      use permissions <- result.try(list.try_map(permissions, permission))
      Ok(Some(PermissionSet(identity, marker, permissions)))
    }
  }
}
pub opaque type DecodedValue { DecodedValue(type_id: String, value: NativeValue) }
type NativeValue {
'''
    source += ''.join(f'  C{i}(lexicon.{native_types[function]})\n' for i, (_, function) in enumerate(rows))
    source += '}\npub opaque type Codec { Codec(type_id: String, descriptor: TypeDescriptor, decode: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure), decode_with_defaults: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure)) }\npub type CodecLookup { ValueCodec(Codec) NonCodec(reason: String) UnknownType }\npub fn codec(type_id: String) -> CodecLookup { case type_id {\n'
    type_descriptors = descriptors(signature)
    source += ''.join(f'  {gleam_quote(identity)} -> ValueCodec(Codec(type_id, {gleam_descriptor(type_descriptors[identity])}, fn(context, wire) {{ result.map(lexicon.decode_{function}(context, wire), fn(value) {{ DecodedValue(type_id, C{i}(value)) }}) }}, fn(context, wire) {{ result.map(lexicon.with_defaults_{function}(context, wire), fn(value) {{ DecodedValue(type_id, C{i}(value)) }}) }}))\n' for i, (identity, function) in enumerate(rows))
    source += ''.join(f'  {gleam_quote(identity)} -> NonCodec({gleam_quote(reason)})\n' for identity, reason in noncodec.items())
    source += '  _ -> UnknownType\n} }\npub fn encode(context: lexicon.Context, value: DecodedValue) -> Result(String, lexicon.ValueFailure) { case value.value {\n'
    source += ''.join(f'  C{i}(value) -> lexicon.encode_{function}(context, value)\n' for i, (_, function) in enumerate(rows))
    source += '} }\npub fn decode(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode(context, wire) }\npub fn decode_with_defaults(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode_with_defaults(context, wire) }\npub fn codec_descriptor(codec: Codec) -> TypeDescriptor { codec.descriptor }\npub fn decoded_type_id(value: DecodedValue) -> String { value.type_id }\n'
    source += 'pub const type_ids: List(String) = [\n' + ''.join(f'  {gleam_quote(n["id"])},\n' for n in signature['nodes']) + ']\n'
    source += 'pub fn definition_type_ids(identity: String) -> List(String) { case identity {\n'
    for definition in signature['definitions']:
        shape = definition['shape']
        ids = [shape['value']] if shape['tag'] in ('Value', 'Message') else [port['contract']['type_id'] for port in shape['value']['inputs']] + [port['contract']['type_id'] for outcome in shape['value']['outcomes'] for port in outcome['value_ports']] if shape['tag'] == 'Operation' else []
        source += f'  {gleam_quote(definition["id"])} -> [' + ', '.join(gleam_quote(identity) for identity in ids) + ']\n'
    source += '  _ -> []\n} }\n'
    return source


def emit_all(adapter_bytes: bytes, signature_bytes: bytes, sources: dict[str, str], rust_indices: dict[int, str], ts_exports: dict[str, str], exchange_bytes: bytes, basis_bytes: bytes) -> tuple[dict[str, str], dict]:
    adapter, signature, exchange, basis = json.loads(adapter_bytes), json.loads(signature_bytes), json.loads(exchange_bytes), json.loads(basis_bytes)
    if exchange["schema"] != "ncoh-checked-generation@5" or exchange["signatures"] != signature or exchange["basis"] != basis:
        raise ValueError("profile exchange/signature mismatch")
    if adapter['schema'] != 'atproto-adapter-library@1' or signature['schema'] != 'ncoh-type-signatures@1':
        raise ValueError('adapter/signature schema mismatch')
    if any(adapter[key] != signature[key] for key in ('identity', 'revision')):
        raise ValueError('adapter/signature identity or revision mismatch')
    mappings = public_mappings(sources, rust_indices, ts_exports)
    all_ids = {node['id'] for node in signature['nodes']}
    noncodec = {item['marker_type']: 'permission-set Unit marker' for item in adapter['permission_sets']}
    for node in signature['nodes']:
        if node['shape']['tag'] == 'Opaque':
            noncodec[node['id']] = 'opaque type without value codec'
    codec_ids = sorted(all_ids - noncodec.keys())
    for language, mapping in mappings.items():
        if set(mapping) != all_ids - {n['id'] for n in signature['nodes'] if n['shape']['tag'] == 'Opaque'}:
            raise ValueError(f'{language} public codec coverage mismatch: missing={sorted(all_ids - mapping.keys() - noncodec.keys())}, extra={sorted(mapping.keys() - all_ids)}')
    counts = {language: {'types': len(all_ids), 'codecs': len(codec_ids), 'non_codecs': len(noncodec)} for language in mappings}
    gleam_types = dict(re.findall(r'pub fn decode_(\w+)\([^)]*\) -> Result\((\w+), ValueFailure\)', sources["gleam"]))
    if set(mappings["gleam"].values()) - gleam_types.keys():
        raise ValueError("Gleam public decode return type mapping is incomplete")
    return {
        'python': emit_python(adapter_bytes, signature, codec_ids, noncodec) + python_profile(exchange, basis),
        'typescript': emit_typescript(adapter_bytes, signature, mappings['typescript'], noncodec) + typescript_profile(next(iter(mappings['typescript'].values()))),
        'rust': emit_rust(adapter_bytes, signature, mappings['rust'], noncodec) + rust_profile(exchange, basis),
        'java': emit_java(adapter_bytes, signature, mappings['java'], noncodec).removesuffix("}\n") + java_profile(exchange, sources['java'], basis) + "}\n",
        'gleam': emit_gleam(adapter_bytes, signature, mappings['gleam'], noncodec, gleam_types) + GLEAM_PROFILE + gleam_generation(exchange, basis),
    }, counts
