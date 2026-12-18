from __future__ import annotations

import ast
import gzip
import json
from pathlib import Path
import re
from .public_operations import (
    gleam_operations,
    gleam_quote,
    java_operations,
    java_public_names,
    python_operations,
    quote,
    rust_operations,
    typescript_operations,
)
from .profile_operations import (
    GLEAM_PROFILE,
    gleam_generation,
    java_profile,
    python_profile,
    rust_profile,
    typescript_profile,
)


def text(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def compress_adapter_library(adapter_bytes: bytes) -> bytes:
    return gzip.compress(adapter_bytes, compresslevel=9, mtime=0)


def public_mappings(sources: dict[str, str]) -> dict[str, dict[str, str]]:
    mappings: dict[str, dict[str, str]] = {}
    for node in ast.parse(sources["python"]).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "TYPE_NAMES" for t in node.targets):
            mappings["python"] = ast.literal_eval(node.value)
            break
    rs_pairs: dict[str, str] = {}
    for line in sources["rust"].splitlines():
        if "pub fn lookup_type(" in line:
            for identity, rust_name in re.findall(r'"((?:[^"\\]|\\.)*)"=>Some\("([^"]+)"\)', line):
                rs_pairs[json.loads(f'"{identity}"')] = rust_name
            break
    mappings["rust"] = rs_pairs
    ts_manifest = re.search(r'export const materializationManifest = Object\.freeze\(\{[^;]*?types: Object\.freeze\((\[[^\]]*\])\)', sources["typescript"])
    if ts_manifest:
        ts_types = json.loads(ts_manifest.group(1))
        mappings["typescript"] = {tid: tid for tid in ts_types}
    mappings["gleam"] = {
        json.loads(identity): function
        for function, identity in re.findall(
            r'pub const ref_(\w+): types\.TypeRef = types\.TypeRef\(types\.SourceRef\([^\n]*\), ("(?:[^"\\]|\\.)*"), \[',
            sources["gleam"],
        )
    }
    mappings["java"] = java_public_names(sources["java"])
    for language in ("python", "rust", "typescript", "java", "gleam"):
        if not mappings.get(language):
            raise ValueError(f"{language} renderer public codec mapping is empty")
    return mappings


def refresh_operations_from_selection(selection: dict | None = None) -> tuple[str, ...]:
    if selection is None:
        selection_path = Path(__file__).resolve().parents[1] / "generator/declarations/sdk-selection.json"
        selection = json.loads(selection_path.read_bytes())
    return tuple(sorted(
        row["identity"]
        for row in selection["operations"]
        if row.get("auth") == "refresh"
    ))


def emit_python(refresh_ops: tuple[str, ...]) -> str:
    return '''from __future__ import annotations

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

''' + python_operations() + '''@dataclass(frozen=True)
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
REFRESH_AUTH_OPERATIONS: frozenset[str] = frozenset((''' + ', '.join(quoted(op) for op in refresh_ops) + '''))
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
''' + python_profile()


def emit_typescript(refresh_ops: tuple[str, ...]) -> str:
    return '''import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import * as lexicon from "./lexicon.js";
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

const _graphGz = readFileSync(new URL("./lexicon.graph.json.gz", import.meta.url));
const _initialized = lexicon.initializeFromBytes(_graphGz);
if (_initialized.tag !== "Initialized") {
  throw new Error(`lexicon initialization failed: ${JSON.stringify(_initialized.failure)}`);
}
export const lexiconRuntime = _initialized.runtime;
const _graphDocument = JSON.parse(gunzipSync(_graphGz).toString("utf8")) as { readonly signatures: RawSignatureDocument };
const signatureDocument = _graphDocument.signatures;
export function signatureLibraryDocument(): unknown { return signatureDocument; }
export const ADAPTER_JSON: string = gunzipSync(readFileSync(new URL("./adapter_library.json.gz", import.meta.url))).toString("utf8");
export const library: AdapterLibrary = JSON.parse(ADAPTER_JSON) as AdapterLibrary;
''' + typescript_operations() + typescript_profile() + '''
const nonCodecsMap = new Map<string, string>(library.permission_sets.map(item => [item.marker_type, "permission-set Unit marker"]));
for (const node of signatureDocument.nodes) {
  if (node.shape.tag === "Opaque") nonCodecsMap.set(node.id, "opaque type without value codec");
}
export const NON_CODECS: ReadonlyMap<string, string> = nonCodecsMap;
const codecsMap = new Map<string, Codec>();
for (const node of signatureDocument.nodes) {
  if (!nonCodecsMap.has(node.id)) {
    codecsMap.set(node.id, new Codec(node.id, new S.SignatureCodec(profileSignatures, node.id), typeDescriptors[node.id]!));
  }
}
export const CODECS: ReadonlyMap<string, Codec> = codecsMap;
export const schema = library.schema;
export const identity = library.identity;
export const revision = library.revision;
export const sources = library.sources;
export const definitions = new Map(library.definitions.map(item => [item.identity, item]));
export const operations = new Map(library.operations.map(item => [item.identity, item]));
export const subscriptions = new Map(library.subscriptions.map(item => [item.identity, item]));
export const permissionSets = new Map(library.permission_sets.map(item => [item.identity, item]));
export const groups = new Map(signatureDocument.groups.map(item => [item.id, item]));
export const annotations = signatureDocument.annotations;
export const authBasis = new Map([...library.operations, ...library.subscriptions].map(item => [item.identity, item.auth_basis]));
export const refreshAuthOperations: ReadonlySet<string> = new Set([''' + ', '.join(quoted(op) for op in refresh_ops) + ''']);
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
  const shape = signatureDocument.definitions.find(item => item.id === identity)?.shape;
  if (!shape || shape.tag === "Symbol") return [];
  if (shape.tag === "Value" || shape.tag === "Message") return [shape.value];
  if (shape.tag === "Operation") return [...shape.value.inputs.map(port => port.contract.type_id), ...shape.value.outcomes.flatMap(outcome => outcome.value_ports.map(port => port.contract.type_id))];
  return [];
}
'''


def emit_rust(mapping: dict[str, str], noncodec: dict[str, str], refresh_ops: tuple[str, ...]) -> str:
    rows = [(identity, name) for identity, name in sorted(mapping.items()) if identity not in noncodec]
    source = '''use crate::lexicon;
use flate2::read::GzDecoder;
use std::any::Any;
use std::io::Read;
use necoherence::semantic_codegen_runtime as rt;
pub use necoherence::semantic_codegen_runtime::RuntimeFailure;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseJsonFailure(pub necoherence::exact_json::JsonSyntaxFailure);
impl std::fmt::Display for ParseJsonFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for ParseJsonFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionAdmissionFailure(pub String);
impl std::fmt::Display for CompositionAdmissionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CompositionAdmissionFailure {}
#[derive(Debug, Clone)]
pub enum AdapterLoadFailure {
    Gzip {
        resource: &'static str,
        source: std::sync::Arc<std::io::Error>,
    },
    Json {
        resource: &'static str,
        source: crate::json_failure::JsonFailure,
    },
    Generation(std::sync::Arc<dyn std::error::Error + Send + Sync + 'static>),
    Basis(rt::GenerationBasisMismatch),
    Admission(std::sync::Arc<dyn std::error::Error + Send + Sync + 'static>),
    MissingOriginField(&'static str),
    LockPoisoned(&'static str),
    MissingRecipe(&'static str),
    MissingComposition,
    MissingSignature(&'static str),
    Serde(crate::json_failure::JsonFailure),
}
impl std::fmt::Display for AdapterLoadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gzip { resource, source } => write!(f, "failed to decompress embedded resource {resource}: {source}"),
            Self::Json { resource, source } => write!(f, "failed to parse embedded JSON {resource}: {source}"),
            Self::Generation(source) => write!(f, "failed to initialize lexicon generation: {source}"),
            Self::Basis(cause) => write!(f, "lexicon basis mismatch: {cause}"),
            Self::Admission(source) => write!(f, "failed to admit signature generation: {source}"),
            Self::MissingOriginField(field) => write!(f, "missing origin field: {field}"),
            Self::LockPoisoned(lock) => write!(f, "lock poisoned: {lock}"),
            Self::MissingRecipe(recipe) => write!(f, "missing recipe {recipe}"),
            Self::MissingComposition => f.write_str("recipe composition absent"),
            Self::MissingSignature(operation) => write!(f, "missing signature for {operation}"),
            Self::Serde(source) => write!(f, "JSON serialization failed: {source}"),
        }
    }
}
impl std::error::Error for AdapterLoadFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gzip { source, .. } => Some(source.as_ref()),
            Self::Json { source, .. } => Some(source),
            Self::Generation(source) => Some(source.as_ref()),
            Self::Basis(cause) => Some(cause),
            Self::Admission(source) => Some(source.as_ref()),
            Self::Serde(source) => Some(source),
            Self::MissingOriginField(_)
            | Self::LockPoisoned(_)
            | Self::MissingRecipe(_)
            | Self::MissingComposition
            | Self::MissingSignature(_) => None,
        }
    }
}
#[derive(Debug)]
pub enum AdapterRuntimeFailure {
    Runtime(RuntimeFailure),
    Basis(rt::GenerationBasisMismatch),
    Json(ParseJsonFailure),
    Number(rt::NumberFailure),
    Bytes {
        operand_path: Vec<String>,
        source: rt::BytesCodecFailure,
    },
    Contract(String),
    Load(AdapterLoadFailure),
}
impl std::fmt::Display for AdapterRuntimeFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime(cause) => write!(f, "{cause}"),
            Self::Basis(cause) => write!(f, "lexicon basis mismatch: {cause}"),
            Self::Json(cause) => write!(f, "JSON parse failed: {cause}"),
            Self::Number(cause) => write!(f, "JSON number encoding failed: {cause}"),
            Self::Bytes { .. } => f.write_str("invalid $bytes"),
            Self::Contract(message) => f.write_str(message),
            Self::Load(cause) => write!(f, "{cause}"),
        }
    }
}
impl std::error::Error for AdapterRuntimeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(cause) => Some(cause),
            Self::Basis(cause) => Some(cause),
            Self::Json(cause) => Some(cause),
            Self::Number(cause) => Some(cause),
            Self::Bytes { source, .. } => Some(source),
            Self::Contract(_) => None,
            Self::Load(cause) => Some(cause),
        }
    }
}
pub const LEXICON_GRAPH_GZ: &[u8] = include_bytes!("lexicon.graph.json.gz");
pub const ADAPTER_LIBRARY_GZ: &[u8] = include_bytes!("adapter_library.json.gz");
pub(crate) fn gunzip_static_for(resource: &'static str, bytes: &[u8]) -> Result<&'static str, AdapterLoadFailure> {
    let mut decoder = GzDecoder::new(bytes);
    let mut text = String::new();
    decoder.read_to_string(&mut text).map_err(|source| AdapterLoadFailure::Gzip {
        resource,
        source: std::sync::Arc::new(source),
    })?;
    Ok(Box::leak(text.into_boxed_str()))
}
pub(crate) fn gunzip_static(bytes: &[u8]) -> Result<&'static str, AdapterLoadFailure> {
    gunzip_static_for("embedded gzip JSON", bytes)
}
pub fn adapter_json() -> Result<&'static str, AdapterLoadFailure> {
    static TEXT: std::sync::OnceLock<Result<&'static str, AdapterLoadFailure>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| gunzip_static_for("adapter_library.json.gz", ADAPTER_LIBRARY_GZ)).clone()
}
fn graph_document_json() -> Result<&'static str, AdapterLoadFailure> {
    static TEXT: std::sync::OnceLock<Result<&'static str, AdapterLoadFailure>> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| gunzip_static_for("lexicon.graph.json.gz", LEXICON_GRAPH_GZ)).clone()
}
pub struct Context { generation: necoherence::signature_admission::CheckedSignatureGeneration }
impl Context {
    pub fn graph(&self) -> &necoherence::semantic_types::SemanticGraph { self.generation.graph() }
    pub fn generation(&self) -> &necoherence::signature_admission::CheckedSignatureGeneration { &self.generation }
    pub fn into_generation(self) -> necoherence::signature_admission::CheckedSignatureGeneration { self.generation }
    pub fn wire_context(&self) -> Result<lexicon::Context<'_>, AdapterRuntimeFailure> {
        self.wire_context_with(lexicon::initialize)
    }
    pub fn wire_context_with<'a, F>(&'a self, initialize: F) -> Result<lexicon::Context<'a>, AdapterRuntimeFailure>
    where
        F: FnOnce(&'a necoherence::signature_admission::CheckedSignatureGeneration) -> Result<lexicon::Context<'a>, rt::GenerationBasisMismatch>,
    {
        initialize(&self.generation).map_err(AdapterRuntimeFailure::Basis)
    }
    fn reference(&self, type_id: &str) -> Result<&necoherence::semantic_types::TypeRef, AdapterRuntimeFailure> {
        self.graph().nodes.iter().find(|node| node.reference.definition_name.as_ref() == type_id).map(|node| &node.reference).ok_or_else(|| AdapterRuntimeFailure::Runtime(RuntimeFailure::UnknownTargetType { target_id: type_id.to_owned() }))
    }
}
fn decode_native<T: lexicon::WireValue>(context: &Context, _type_id: &str, value: rt::JsonValue) -> Result<T, AdapterRuntimeFailure> {
    let cx = context.wire_context()?;
    lexicon::decode_value(&cx, value).map_err(AdapterRuntimeFailure::Runtime)
}
fn decode_defaulted<T: lexicon::WireValue>(context: &Context, _type_id: &str, value: rt::JsonValue) -> Result<(T, Vec<necoherence::semantic_validation::DefaultApplication>, rt::JsonValue), AdapterRuntimeFailure> {
    let cx = context.wire_context()?;
    let decoded = lexicon::decode_value_with_defaults::<T>(&cx, value).map_err(AdapterRuntimeFailure::Runtime)?;
    let applications = decoded.applications().to_vec();
    let json = decoded.write_wire().clone();
    Ok((decoded.into_value(), applications, json))
}
pub fn encode_native<T: lexicon::WireValue>(context: &Context, type_id: &str, value: &T) -> Result<String, AdapterRuntimeFailure> {
    let cx = context.wire_context()?;
    let wire = value.write_wire(&cx).map_err(AdapterRuntimeFailure::Runtime)?;
    encode_validated_json(context, type_id, &wire)
}
fn validate_json(context: &Context, type_id: &str, wire: &rt::JsonValue) -> Result<(), AdapterRuntimeFailure> {
    let mut validator = necoherence::semantic_validation::PreparedValidator::new(context.graph(), necoherence::semantic_validation::FormatWorkspace::empty());
    match validator.accepts_value(context.reference(type_id)?, wire) {
        necoherence::semantic_types::ValueDecision::Accepted => Ok(()),
        necoherence::semantic_types::ValueDecision::Rejected(failure) => Err(AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(necoherence::semantic_validation::ValidationFailure::Value(failure)))),
        necoherence::semantic_types::ValueDecision::Unresolved(obligations) => Err(AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(necoherence::semantic_validation::ValidationFailure::Unresolved(obligations)))),
    }
}
fn encode_validated_json(context: &Context, type_id: &str, wire: &rt::JsonValue) -> Result<String, AdapterRuntimeFailure> {
    validate_json(context, type_id, wire)?;
    rt::encode_json(wire).map_err(AdapterRuntimeFailure::Number)
}

fn json_field<'a>(value: &'a rt::JsonValue, key: &str) -> Option<&'a rt::JsonValue> {
    match value {
        rt::JsonValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}
fn json_str(value: &rt::JsonValue) -> Option<&str> {
    match value {
        rt::JsonValue::Str(text) => Some(text.as_str()),
        _ => None,
    }
}
fn json_arr(value: &rt::JsonValue) -> Option<&[rt::JsonValue]> {
    match value {
        rt::JsonValue::Arr(items) => Some(items.as_slice()),
        _ => None,
    }
}
fn json_obj(value: &rt::JsonValue) -> Option<&[(String, rt::JsonValue)]> {
    match value {
        rt::JsonValue::Obj(members) => Some(members.as_slice()),
        _ => None,
    }
}
fn invalid_adapter_field(field: &str) -> AdapterLoadFailure {
    AdapterLoadFailure::Generation(std::sync::Arc::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("missing or invalid field: {field}"),
    )))
}
fn req_field<'a>(value: &'a rt::JsonValue, key: &str) -> Result<&'a rt::JsonValue, AdapterLoadFailure> {
    json_field(value, key).ok_or_else(|| invalid_adapter_field(key))
}
fn req_str<'a>(value: &'a rt::JsonValue, key: &str) -> Result<&'a str, AdapterLoadFailure> {
    json_str(req_field(value, key)?).ok_or_else(|| invalid_adapter_field(key))
}
fn req_arr<'a>(value: &'a rt::JsonValue, key: &str) -> Result<&'a [rt::JsonValue], AdapterLoadFailure> {
    json_arr(req_field(value, key)?).ok_or_else(|| invalid_adapter_field(key))
}
fn req_string_vec(value: &rt::JsonValue, key: &str) -> Result<Vec<String>, AdapterLoadFailure> {
    req_arr(value, key)?
        .iter()
        .map(|item| json_str(item).map(str::to_owned).ok_or_else(|| invalid_adapter_field(key)))
        .collect()
}

#[derive(Debug, Clone)]
pub struct SourceIdentity { pub repository: String, pub revision: String, pub path: String, pub content_digest: String }
#[derive(Debug, Clone)]
pub struct Origin { pub source: SourceIdentity, pub locator: Vec<String> }
#[derive(Debug, Clone)]
pub struct AuthBasis { pub status: String, pub owner: String, pub evidence: String, pub origins: Vec<Origin> }
#[derive(Debug, Clone)]
pub struct Body { pub type_id: String, pub encoding: Option<String> }
#[derive(Debug, Clone)]
pub struct DeclaredError { pub name: String, pub outcome_id: String, pub type_id: String, pub source: Origin }
#[derive(Debug, Clone)]
pub struct Operation { pub identity: String, pub kind: String, pub effect_class: String, pub method: String, pub path: String, pub params: String, pub input: Body, pub output: Body, pub declared_errors: Vec<DeclaredError>, pub source: Origin, pub auth_basis: AuthBasis, pub external_outcomes: Vec<String> }
#[derive(Debug, Clone)]
pub struct Subscription { pub identity: String, pub method: String, pub path: String, pub params: String, pub message: Body, pub declared_errors: Vec<DeclaredError>, pub source: Origin, pub auth_basis: AuthBasis }
#[derive(Debug, Clone)]
pub struct PermissionInterpretation { pub status: String, pub reason: rt::JsonValue, pub declaration: rt::JsonValue, pub unknown: std::collections::BTreeMap<String, rt::JsonValue>, pub understood: Option<rt::JsonValue> }
#[derive(Debug, Clone)]
pub struct PermissionSet { pub identity: String, pub marker_type: String, pub permissions: Vec<PermissionInterpretation> }
#[derive(Debug, Clone)]
pub struct Declaration { pub identity: String, pub kind: String, pub group: String, pub source: Origin, pub semantic_status: String, pub unsupported_attributes: Vec<rt::JsonValue>, pub issues: Vec<rt::JsonValue> }
#[derive(Debug, Clone)]
pub struct ExternalCatalog { pub schema: String, pub sources: Vec<SourceIdentity>, pub conditions: Vec<rt::JsonValue>, pub bindings: Vec<rt::JsonValue> }
#[derive(Debug, Clone)]
pub struct AdapterLibrary { pub schema: String, pub identity: String, pub revision: String, pub sources: Vec<SourceIdentity>, pub definitions: Vec<Declaration>, pub values: Vec<rt::JsonValue>, pub records: Vec<rt::JsonValue>, pub tokens: Vec<rt::JsonValue>, pub operations: Vec<Operation>, pub subscriptions: Vec<Subscription>, pub permission_sets: Vec<PermissionSet>, pub unsupported_attributes: Vec<rt::JsonValue>, pub semantic_issues: Vec<rt::JsonValue>, pub constraints: Vec<rt::JsonValue>, pub external: ExternalCatalog }
impl AdapterLibrary {
    pub fn operation(&self, identity: &str) -> Option<&Operation> { self.operations.iter().find(|item| item.identity == identity) }
    pub fn subscription(&self, identity: &str) -> Option<&Subscription> { self.subscriptions.iter().find(|item| item.identity == identity) }
    pub fn permission_set(&self, identity: &str) -> Option<&PermissionSet> { self.permission_sets.iter().find(|item| item.identity == identity) }
    pub fn declaration(&self, identity: &str) -> Option<&Declaration> { self.definitions.iter().find(|item| item.identity == identity) }
}
fn source_identity_from_value(value: &rt::JsonValue) -> Result<SourceIdentity, AdapterLoadFailure> {
    Ok(SourceIdentity {
        repository: req_str(value, "repository")?.to_owned(),
        revision: req_str(value, "revision")?.to_owned(),
        path: req_str(value, "path")?.to_owned(),
        content_digest: req_str(value, "content_digest")?.to_owned(),
    })
}
fn auth_basis_from_value(value: &rt::JsonValue) -> Result<AuthBasis, AdapterLoadFailure> {
    Ok(AuthBasis {
        status: req_str(value, "status")?.to_owned(),
        owner: req_str(value, "owner")?.to_owned(),
        evidence: req_str(value, "evidence")?.to_owned(),
        origins: req_arr(value, "origins")?.iter().map(parse_origin).collect::<Result<Vec<_>, _>>()?,
    })
}
fn body_from_value(value: &rt::JsonValue) -> Result<Body, AdapterLoadFailure> {
    let encoding = match req_field(value, "encoding")? {
        rt::JsonValue::Null => None,
        rt::JsonValue::Str(text) => Some(text.clone()),
        _ => return Err(invalid_adapter_field("encoding")),
    };
    Ok(Body {
        type_id: req_str(value, "type_id")?.to_owned(),
        encoding,
    })
}
fn declared_error_from_value(value: &rt::JsonValue) -> Result<DeclaredError, AdapterLoadFailure> {
    Ok(DeclaredError {
        name: req_str(value, "name")?.to_owned(),
        outcome_id: req_str(value, "outcome_id")?.to_owned(),
        type_id: req_str(value, "type_id")?.to_owned(),
        source: parse_origin(req_field(value, "source")?)?,
    })
}
fn operation_from_value(value: &rt::JsonValue) -> Result<Operation, AdapterLoadFailure> {
    Ok(Operation {
        identity: req_str(value, "identity")?.to_owned(),
        kind: req_str(value, "kind")?.to_owned(),
        effect_class: req_str(value, "effect_class")?.to_owned(),
        method: req_str(value, "method")?.to_owned(),
        path: req_str(value, "path")?.to_owned(),
        params: req_str(value, "params")?.to_owned(),
        input: body_from_value(req_field(value, "input")?)?,
        output: body_from_value(req_field(value, "output")?)?,
        declared_errors: req_arr(value, "declared_errors")?.iter().map(declared_error_from_value).collect::<Result<Vec<_>, _>>()?,
        source: parse_origin(req_field(value, "source")?)?,
        auth_basis: auth_basis_from_value(req_field(value, "auth_basis")?)?,
        external_outcomes: req_string_vec(value, "external_outcomes")?,
    })
}
fn subscription_from_value(value: &rt::JsonValue) -> Result<Subscription, AdapterLoadFailure> {
    Ok(Subscription {
        identity: req_str(value, "identity")?.to_owned(),
        method: req_str(value, "method")?.to_owned(),
        path: req_str(value, "path")?.to_owned(),
        params: req_str(value, "params")?.to_owned(),
        message: body_from_value(req_field(value, "message")?)?,
        declared_errors: req_arr(value, "declared_errors")?.iter().map(declared_error_from_value).collect::<Result<Vec<_>, _>>()?,
        source: parse_origin(req_field(value, "source")?)?,
        auth_basis: auth_basis_from_value(req_field(value, "auth_basis")?)?,
    })
}
fn permission_interpretation_from_value(value: &rt::JsonValue) -> Result<PermissionInterpretation, AdapterLoadFailure> {
    let unknown_members = json_obj(req_field(value, "unknown")?).ok_or_else(|| invalid_adapter_field("unknown"))?;
    let mut unknown = std::collections::BTreeMap::new();
    for (k, v) in unknown_members {
        unknown.insert(k.clone(), v.clone());
    }
    let understood = match req_field(value, "understood")? {
        rt::JsonValue::Null => None,
        other => Some(other.clone()),
    };
    Ok(PermissionInterpretation {
        status: req_str(value, "status")?.to_owned(),
        reason: req_field(value, "reason")?.clone(),
        declaration: req_field(value, "declaration")?.clone(),
        unknown,
        understood,
    })
}
pub(crate) fn permission_set_from_value(value: &rt::JsonValue) -> Result<PermissionSet, AdapterLoadFailure> {
    Ok(PermissionSet {
        identity: req_str(value, "identity")?.to_owned(),
        marker_type: req_str(value, "marker_type")?.to_owned(),
        permissions: req_arr(value, "permissions")?.iter().map(permission_interpretation_from_value).collect::<Result<Vec<_>, _>>()?,
    })
}
fn declaration_from_value(value: &rt::JsonValue) -> Result<Declaration, AdapterLoadFailure> {
    Ok(Declaration {
        identity: req_str(value, "identity")?.to_owned(),
        kind: req_str(value, "kind")?.to_owned(),
        group: req_str(value, "group")?.to_owned(),
        source: parse_origin(req_field(value, "source")?)?,
        semantic_status: req_str(value, "semantic_status")?.to_owned(),
        unsupported_attributes: req_arr(value, "unsupported_attributes")?.to_vec(),
        issues: req_arr(value, "issues")?.to_vec(),
    })
}
fn external_catalog_from_value(value: &rt::JsonValue) -> Result<ExternalCatalog, AdapterLoadFailure> {
    Ok(ExternalCatalog {
        schema: req_str(value, "schema")?.to_owned(),
        sources: req_arr(value, "sources")?.iter().map(source_identity_from_value).collect::<Result<Vec<_>, _>>()?,
        conditions: req_arr(value, "conditions")?.to_vec(),
        bindings: req_arr(value, "bindings")?.to_vec(),
    })
}
pub fn library_from_value(value: &rt::JsonValue) -> Result<AdapterLibrary, AdapterLoadFailure> {
    Ok(AdapterLibrary {
        schema: req_str(value, "schema")?.to_owned(),
        identity: req_str(value, "identity")?.to_owned(),
        revision: req_str(value, "revision")?.to_owned(),
        sources: req_arr(value, "sources")?.iter().map(source_identity_from_value).collect::<Result<Vec<_>, _>>()?,
        definitions: req_arr(value, "definitions")?.iter().map(declaration_from_value).collect::<Result<Vec<_>, _>>()?,
        values: req_arr(value, "values")?.to_vec(),
        records: req_arr(value, "records")?.to_vec(),
        tokens: req_arr(value, "tokens")?.to_vec(),
        operations: req_arr(value, "operations")?.iter().map(operation_from_value).collect::<Result<Vec<_>, _>>()?,
        subscriptions: req_arr(value, "subscriptions")?.iter().map(subscription_from_value).collect::<Result<Vec<_>, _>>()?,
        permission_sets: req_arr(value, "permission_sets")?.iter().map(permission_set_from_value).collect::<Result<Vec<_>, _>>()?,
        unsupported_attributes: req_arr(value, "unsupported_attributes")?.to_vec(),
        semantic_issues: req_arr(value, "semantic_issues")?.to_vec(),
        constraints: req_arr(value, "constraints")?.to_vec(),
        external: external_catalog_from_value(req_field(value, "external")?)?,
    })
}
pub const REFRESH_AUTH_OPERATIONS: &[&str] = &[''' + ', '.join(quoted(op) for op in refresh_ops) + '''];
''' + rust_operations() + '''pub fn library() -> Result<AdapterLibrary, AdapterLoadFailure> {
    let value = necoherence::exact_json::parse_json_text(adapter_json()?).map_err(|source| AdapterLoadFailure::Json {
        resource: "adapter_library.json.gz",
        source: crate::json_failure::JsonFailure::from_syntax(source),
    })?;
    library_from_value(&value)
}
#[derive(Debug, Clone)]
pub struct SignatureMetadata { pub groups: Vec<rt::JsonValue>, pub annotations: Vec<rt::JsonValue>, pub definitions: Vec<rt::JsonValue> }
pub fn signature_metadata_from_value(value: &rt::JsonValue) -> Result<SignatureMetadata, AdapterLoadFailure> {
    Ok(SignatureMetadata {
        groups: req_arr(value, "groups")?.to_vec(),
        annotations: req_arr(value, "annotations")?.to_vec(),
        definitions: req_arr(value, "definitions")?.to_vec(),
    })
}
pub fn signature_metadata() -> Result<SignatureMetadata, AdapterLoadFailure> {
    let value = necoherence::exact_json::parse_json_text(graph_index()?.metadata_json).map_err(|source| AdapterLoadFailure::Json {
        resource: "lexicon.graph.json.gz",
        source: crate::json_failure::JsonFailure::from_syntax(source),
    })?;
    signature_metadata_from_value(&value)
}
impl SignatureMetadata {
    pub fn group(&self, identity: &str) -> Option<&rt::JsonValue> { self.groups.iter().find(|item| json_field(item, "id").and_then(json_str) == Some(identity)) }
    pub fn annotations_for<'a>(&'a self, target: &'a rt::JsonValue) -> impl Iterator<Item = &'a rt::JsonValue> { self.annotations.iter().filter(move |item| json_field(item, "target") == Some(target)) }
    pub fn definition_type_ids(&self, identity: &str) -> Vec<&str> {
        let Some(item) = self.definitions.iter().find(|item| json_field(item, "id").and_then(json_str) == Some(identity)) else { return Vec::new() };
        let Some(shape) = json_field(item, "shape") else { return Vec::new() };
        match json_field(shape, "tag").and_then(json_str) {
            Some("Value" | "Message") => json_field(shape, "value").and_then(json_str).into_iter().collect(),
            Some("Operation") => {
                let mut result = Vec::new();
                let Some(op) = json_field(shape, "value") else { return result };
                if let Some(inputs) = json_field(op, "inputs").and_then(json_arr) {
                    for port in inputs {
                        if let Some(tid) = json_field(port, "contract").and_then(|c| json_field(c, "type_id")).and_then(json_str) {
                            result.push(tid);
                        }
                    }
                }
                if let Some(outcomes) = json_field(op, "outcomes").and_then(json_arr) {
                    for outcome in outcomes {
                        if let Some(ports) = json_field(outcome, "value_ports").and_then(json_arr) {
                            for port in ports {
                                if let Some(tid) = json_field(port, "contract").and_then(|c| json_field(c, "type_id")).and_then(json_str) {
                                    result.push(tid);
                                }
                            }
                        }
                    }
                }
                result
            }
            _ => Vec::new(),
        }
    }
}
pub struct DecodedValue {
    type_id: &'static str,
    value: Box<dyn Any + Send + Sync>,
    json: rt::JsonValue,
    encode: fn(&Context, &'static str, &(dyn Any + Send + Sync)) -> Result<String, AdapterRuntimeFailure>,
    applications: Vec<necoherence::semantic_validation::DefaultApplication>,
}
impl std::fmt::Debug for DecodedValue { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("DecodedValue").field("type_id", &self.type_id).finish() } }
impl DecodedValue {
    pub fn type_id(&self) -> &'static str { self.type_id }
    pub fn json(&self) -> &rt::JsonValue { &self.json }
    pub fn into_json(self) -> rt::JsonValue { self.json }
    pub fn applications(&self) -> &[necoherence::semantic_validation::DefaultApplication] { &self.applications }
    fn encode(self, context: &Context) -> Result<String, AdapterRuntimeFailure> { (self.encode)(context, self.type_id, self.value.as_ref()) }
}
pub fn extract<T: lexicon::WireValue + 'static>(decoded: DecodedValue) -> Result<T, AdapterRuntimeFailure> {
    let type_id = decoded.type_id;
    decoded.value.downcast::<T>().map(|boxed| *boxed).map_err(|value| {
        drop(value);
        AdapterRuntimeFailure::Contract(format!("native TypeId mismatch for {type_id}"))
    })
}
fn encode_typed<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, value: &(dyn Any + Send + Sync)) -> Result<String, AdapterRuntimeFailure> {
    let typed = value.downcast_ref::<T>().ok_or_else(|| AdapterRuntimeFailure::Contract("native TypeId mismatch".to_owned()))?;
    encode_native(context, type_id, typed)
}
fn decode_value_typed<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, value: rt::JsonValue) -> Result<DecodedValue, AdapterRuntimeFailure> {
    let json = value.clone();
    let typed = decode_native::<T>(context, type_id, value)?;
    Ok(DecodedValue { type_id, value: Box::new(typed), json, encode: encode_typed::<T>, applications: Vec::new() })
}
fn decode_typed<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> {
    let value = necoherence::exact_json::parse_json_text(wire).map_err(|err| AdapterRuntimeFailure::Json(ParseJsonFailure(err)))?;
    decode_value_typed::<T>(context, type_id, value)
}
fn decode_typed_defaults<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> {
    let value = necoherence::exact_json::parse_json_text(wire).map_err(|err| AdapterRuntimeFailure::Json(ParseJsonFailure(err)))?;
    let (typed, applications, json) = decode_defaulted::<T>(context, type_id, value)?;
    Ok(DecodedValue { type_id, value: Box::new(typed), json, encode: encode_typed::<T>, applications })
}
fn encode_graph_json(context: &Context, type_id: &'static str, value: &(dyn Any + Send + Sync)) -> Result<String, AdapterRuntimeFailure> {
    let json = value.downcast_ref::<rt::JsonValue>().ok_or_else(|| AdapterRuntimeFailure::Contract("graph JsonValue mismatch".to_owned()))?;
    encode_validated_json(context, type_id, json)
}
pub(crate) fn decode_value_graph_json(context: &Context, type_id: &'static str, value: rt::JsonValue) -> Result<DecodedValue, AdapterRuntimeFailure> {
    validate_json(context, type_id, &value)?;
    let json = value.clone();
    Ok(DecodedValue { type_id, value: Box::new(value), json, encode: encode_graph_json, applications: Vec::new() })
}
pub(crate) fn decode_graph_json(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> {
    let value = necoherence::exact_json::parse_json_text(wire).map_err(|err| AdapterRuntimeFailure::Json(ParseJsonFailure(err)))?;
    decode_value_graph_json(context, type_id, value)
}
fn decode_graph_json_defaults(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> {
    let reference = context.reference(type_id)?;
    let validator = necoherence::semantic_validation::PreparedValidator::new(context.graph(), necoherence::semantic_validation::FormatWorkspace::empty());
    let defaulted = necoherence::semantic_validation::decode_with_defaults(&validator, reference, wire).map_err(|err| AdapterRuntimeFailure::Runtime(RuntimeFailure::Defaults(err)))?;
    let applications = defaulted.applications().to_vec();
    let json = defaulted.value().clone();
    Ok(DecodedValue { type_id, value: Box::new(json.clone()), json, encode: encode_graph_json, applications })
}
pub struct Codec {
    pub type_id: &'static str,
    descriptor: TypeDescriptor,
    decode: fn(&Context, &'static str, &str) -> Result<DecodedValue, AdapterRuntimeFailure>,
    decode_value: fn(&Context, &'static str, rt::JsonValue) -> Result<DecodedValue, AdapterRuntimeFailure>,
    decode_with_defaults: fn(&Context, &'static str, &str) -> Result<DecodedValue, AdapterRuntimeFailure>,
}
impl Codec {
    pub fn descriptor(&self) -> TypeDescriptor { self.descriptor }
    pub fn field_names(&self) -> &'static [&'static str] { self.descriptor.field_names }
    pub fn decode(&self, context: &Context, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> { (self.decode)(context, self.type_id, wire) }
    pub fn decode_value(&self, context: &Context, value: rt::JsonValue) -> Result<DecodedValue, AdapterRuntimeFailure> { (self.decode_value)(context, self.type_id, value) }
    pub fn decode_with_defaults(&self, context: &Context, wire: &str) -> Result<DecodedValue, AdapterRuntimeFailure> { (self.decode_with_defaults)(context, self.type_id, wire) }
    pub fn encode(&self, context: &Context, value: DecodedValue) -> Result<String, AdapterRuntimeFailure> {
        if value.type_id != self.type_id { return Err(AdapterRuntimeFailure::Contract("codec TypeId mismatch".to_owned())); }
        value.encode(context)
    }
}
pub enum CodecLookup { Codec(Codec), NonCodec(&'static str), UnknownType }
pub fn codec(type_id: &str) -> Result<CodecLookup, AdapterLoadFailure> {
    let index = graph_index()?;
    if let Some(&reason) = index.non_codecs.get(type_id) {
        return Ok(CodecLookup::NonCodec(reason));
    }
    let Some(&descriptor) = index.descriptors.get(type_id) else {
        return Ok(CodecLookup::UnknownType);
    };
    let (decode, decode_value, decode_with_defaults): (
        fn(&Context, &'static str, &str) -> Result<DecodedValue, AdapterRuntimeFailure>,
        fn(&Context, &'static str, rt::JsonValue) -> Result<DecodedValue, AdapterRuntimeFailure>,
        fn(&Context, &'static str, &str) -> Result<DecodedValue, AdapterRuntimeFailure>,
    ) = match descriptor.type_id {
'''
    source += ''.join(
        f'        {quoted(identity)} => (decode_typed::<lexicon::{name}>, decode_value_typed::<lexicon::{name}>, decode_typed_defaults::<lexicon::{name}>),\n'
        for identity, name in rows
    )
    source += '''        _ => (decode_graph_json, decode_value_graph_json, decode_graph_json_defaults),
    };
    Ok(CodecLookup::Codec(Codec { type_id: descriptor.type_id, descriptor, decode, decode_value, decode_with_defaults }))
}
''' + rust_profile()
    return source


def emit_java(refresh_ops: tuple[str, ...]) -> str:
    return '''package neco.atproto.adapter;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import neco.atproto.lexicon.Lexicon;
import necoherence.semantic.TypeSignatures;
import static necoherence.semantic.SemanticValues.*;

public final class Adapter {
    private Adapter() {}
    private static final String GRAPH_RESOURCE = "/neco/atproto/lexicon.graph.json.gz";
    private static final String ADAPTER_RESOURCE = "/neco/atproto/adapter_library.json.gz";
    private static byte[] readResourceBytes(String path) {
        try (InputStream stream = Adapter.class.getResourceAsStream(path)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + path);
            return stream.readAllBytes();
        } catch (IOException error) {
            throw new ExceptionInInitializerError(error);
        }
    }
    private static String gunzipResource(String path) {
        try (InputStream stream = Adapter.class.getResourceAsStream(path)) {
            if (stream == null) throw new IllegalStateException("Missing resource: " + path);
            try (GZIPInputStream gzip = new GZIPInputStream(stream)) {
                return new String(gzip.readAllBytes(), StandardCharsets.UTF_8);
            }
        } catch (IOException error) {
            throw new ExceptionInInitializerError(error);
        }
    }
    private static WireValue parse(String text) { try { return TypeSignatures.parseWire(text); } catch (Exception failure) { throw new IllegalArgumentException("embedded adapter JSON", failure); } }
    private static final byte[] GRAPH_GZ = readResourceBytes(GRAPH_RESOURCE);
    public static final Lexicon.Runtime LEXICON_RUNTIME = initLexiconRuntime();
    private static Lexicon.Runtime initLexiconRuntime() {
        try { return Lexicon.initializeFromBytes(GRAPH_GZ); }
        catch (TypeSignatures.CompressedGraphFailure failure) { throw new ExceptionInInitializerError(failure); }
    }
    private static final String GRAPH_DOCUMENT_JSON = gunzipResource(GRAPH_RESOURCE);
    private static final WireValue GRAPH_DOCUMENT = parse(GRAPH_DOCUMENT_JSON);
    private static final WireValue SIGNATURE_LIBRARY = field(GRAPH_DOCUMENT, "signatures");
    private static final String ADAPTER_JSON = gunzipResource(ADAPTER_RESOURCE);
    public static String adapterJson() { return ADAPTER_JSON; }
    public static final WireValue LIBRARY = parse(ADAPTER_JSON);
    public static final String SCHEMA = string(LIBRARY, "schema");
    public static final String IDENTITY = string(LIBRARY, "identity");
    public static final String REVISION = string(LIBRARY, "revision");
    public static WireValue field(WireValue value, String name) { if (value instanceof ObjectValue object) return object.members().stream().filter(item -> item.key().equals(name)).map(Member::value).findFirst().orElseThrow(() -> new IllegalArgumentException("missing field: " + name)); throw new IllegalArgumentException("expected object"); }
    public static String string(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof StringValue string) return string.value(); throw new IllegalArgumentException("expected string: " + name); }
    public static List<WireValue> items(WireValue value, String name) { WireValue item = field(value,name); if (item instanceof ArrayValue array) return array.items(); throw new IllegalArgumentException("expected array: " + name); }
    private static Optional<WireValue> lookup(List<WireValue> items, String key, String identity) { return items.stream().filter(item -> string(item,key).equals(identity)).findFirst(); }
''' + java_operations() + '''    public record Body(String typeId, Optional<String> encoding) { static Body from(WireValue value) { WireValue encoding = field(value,"encoding"); return new Body(string(value,"type_id"), encoding instanceof StringValue item ? Optional.of(item.value()) : Optional.empty()); } }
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
    public static final List<WireValue> GROUPS = items(SIGNATURE_LIBRARY,"groups");
    public static final List<WireValue> ANNOTATIONS = items(SIGNATURE_LIBRARY,"annotations");
    public static final Set<String> REFRESH_AUTH_OPERATIONS = Set.of(''' + ', '.join(quoted(op) for op in refresh_ops) + ''');
    public static Optional<Operation> operation(String identity) { return OPERATIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<Subscription> subscription(String identity) { return SUBSCRIPTIONS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<PermissionSet> permissionSet(String identity) { return PERMISSION_SETS.stream().filter(item -> item.identity().equals(identity)).findFirst(); }
    public static Optional<WireValue> declaration(String identity) { return lookup(DEFINITIONS,"identity",identity); }
    public static Optional<WireValue> group(String identity) { return lookup(GROUPS,"id",identity); }
    public static List<WireValue> annotationsFor(WireValue target) { return ANNOTATIONS.stream().filter(item -> field(item,"target").equals(target)).toList(); }
    public static List<String> definitionTypeIds(String identity) {
        Optional<WireValue> definition = lookup(items(SIGNATURE_LIBRARY,"definitions"),"id",identity);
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
    public static final Map<String,String> NON_CODECS = nonCodecMap();
    private static Map<String,String> nonCodecMap() {
        Map<String,String> values = new LinkedHashMap<>();
        for (PermissionSet set : PERMISSION_SETS) values.put(set.markerType(), "permission-set Unit marker");
        for (TypeDescriptor descriptor : TYPE_DESCRIPTORS.values()) {
            if (descriptor.kind().equals("Opaque")) values.put(descriptor.typeId(), "opaque type without value codec");
        }
        return Collections.unmodifiableMap(values);
    }
    private static Lexicon.Codec<WireValue> graphCodec(String typeId) {
        WireValue ref = TypeSignatures.typeReference(typeId);
        return new Lexicon.Codec<>(
            wire -> PROFILE_CONTEXT.decode(ref, wire),
            wire -> PROFILE_CONTEXT.decodeWithDefaults(ref, wire).value(),
            value -> { PROFILE_CONTEXT.validate(ref, value); return encodeWire(value); }
        );
    }
    public static final Map<String,Lexicon.Codec<?>> CODECS = codecMap();
    private static Map<String,Lexicon.Codec<?>> codecMap() {
        Map<String,Lexicon.Codec<?>> materialized = LEXICON_RUNTIME.codecs();
        Map<String,Lexicon.Codec<?>> values = new LinkedHashMap<>();
        for (String id : TYPE_DESCRIPTORS.keySet()) {
            if (NON_CODECS.containsKey(id)) continue;
            Lexicon.Codec<?> found = materialized.get(id);
            values.put(id, found != null ? found : graphCodec(id));
        }
        return Collections.unmodifiableMap(values);
    }
    public static CodecLookup codec(String typeId) {
        String reason = NON_CODECS.get(typeId);
        if (reason != null) return new NonCodec(typeId, reason);
        Lexicon.Codec<?> found = CODECS.get(typeId);
        if (found != null) return new ValueCodec(typeId, found, found.defaultDecoder(), TYPE_DESCRIPTORS.get(typeId));
        return new UnknownType(typeId);
    }
''' + java_profile() + '}\n'


def emit_gleam(signature: dict, mapping: dict[str, str], noncodec: dict[str, str], native_types: dict[str, str], refresh_ops: tuple[str, ...]) -> str:
    rows = [(identity, function) for identity, function in sorted(mapping.items()) if identity not in noncodec]
    source = '''import gleam/list
import gleam/result
import gleam/string
import gleam/option.{type Option, None, Some}
import neco_atproto/lexicon
import necoherence/exact_json as json
import necoherence/semantic_generation_values as values
import necoherence/semantic_signatures as signatures
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation
import necoherence/semantic_generation_runtime as runtime

''' + gleam_operations() + '''@external(erlang, "adapter_ffi", "adapter_json")
fn ffi_adapter_json() -> Result(String, String)
@external(erlang, "adapter_ffi", "metadata_json")
fn ffi_metadata_json() -> Result(String, String)
@external(erlang, "adapter_ffi", "non_codec_reason")
fn ffi_non_codec_reason(type_id: String) -> Result(String, Nil)
@external(erlang, "adapter_ffi", "definition_type_ids")
fn ffi_definition_type_ids(identity: String) -> List(String)

pub type Library { Library(value: json.JsonValue, metadata: json.JsonValue) }
pub fn initialize() -> Result(Library, signatures.Failure) {
  use raw_adapter <- result.try(result.map_error(ffi_adapter_json(), signatures.syntax))
  use raw_metadata <- result.try(result.map_error(ffi_metadata_json(), signatures.syntax))
  use value <- result.try(result.map_error(values.parse_wire(raw_adapter), signatures.Json))
  use metadata <- result.try(result.map_error(values.parse_wire(raw_metadata), signatures.Json))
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
pub const refresh_auth_operations: List(String) = [''' + ', '.join(gleam_quote(op) for op in refresh_ops) + ''']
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
fn graph_type_ref(context: lexicon.Context, type_id: String) -> Result(#(validation.PreparedGraph, types.TypeRef), lexicon.ValueFailure) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case list.find(graph.nodes, fn(node) { node.reference.definition_name == type_id }) {
    Ok(node) -> Ok(#(validation.prepare(graph), node.reference))
    Error(_) -> {
      let reference = types.TypeRef(types.SourceRef("", "", "", "", "", None), type_id, [])
      Error(runtime.Constraint(validation.Unresolved([types.SemanticObligation(reference, [], types.UnresolvedTypeReason, types.occurrence(reference), graph.profile.reference)])))
    }
  }
}
fn decode_graph_json(type_id: String, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use raw <- result.try(result.map_error(values.parse_wire(wire), fn(failure) { runtime.Wire(reference, failure) }))
  use _ <- result.try(runtime.validate_value(prep, reference, raw))
  Ok(DecodedValue(type_id, GraphJson(raw)))
}
fn decode_graph_json_defaults(type_id: String, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use raw <- result.try(result.map_error(values.parse_wire(wire), fn(failure) { runtime.Wire(reference, failure) }))
  use defaulted <- result.try(result.map_error(validation.materialize_defaults(prep, reference, raw), runtime.Constraint))
  Ok(DecodedValue(type_id, GraphJson(validation.defaulted_value(defaulted))))
}
fn encode_graph_json(type_id: String, context: lexicon.Context, raw: json.JsonValue) -> Result(String, lexicon.ValueFailure) {
  use #(prep, reference) <- result.try(graph_type_ref(context, type_id))
  use _ <- result.try(runtime.validate_value(prep, reference, raw))
  result.map_error(values.encode_wire(raw), fn(failure) { runtime.Wire(reference, failure) })
}
pub opaque type DecodedValue { DecodedValue(type_id: String, value: NativeValue) }
type NativeValue {
  GraphJson(json.JsonValue)
'''
    source += ''.join(f'  C{i}(lexicon.{native_types[function]})\n' for i, (_, function) in enumerate(rows))
    source += '''}
pub opaque type Codec { Codec(type_id: String, descriptor: TypeDescriptor, decode: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure), decode_with_defaults: fn(lexicon.Context, String) -> Result(DecodedValue, lexicon.ValueFailure)) }
pub type CodecLookup { ValueCodec(Codec) NonCodec(reason: String) UnknownType }
pub fn codec(type_id: String) -> CodecLookup {
  case ffi_non_codec_reason(type_id) {
    Ok(reason) -> NonCodec(reason)
    Error(_) -> case type_descriptor(type_id) {
      None -> UnknownType
      Some(descriptor) -> case type_id {
'''
    source += ''.join(
        f'        {gleam_quote(identity)} -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) {{ result.map(lexicon.decode_{function}(context, wire), fn(value) {{ DecodedValue(type_id, C{i}(value)) }}) }}, fn(context, wire) {{ result.map(lexicon.with_defaults_{function}(context, wire), fn(value) {{ DecodedValue(type_id, C{i}(value)) }}) }}))\n'
        for i, (identity, function) in enumerate(rows)
    )
    source += '''        _ -> ValueCodec(Codec(type_id, descriptor, fn(context, wire) { decode_graph_json(type_id, context, wire) }, fn(context, wire) { decode_graph_json_defaults(type_id, context, wire) }))
      }
    }
  }
}
pub fn encode(context: lexicon.Context, value: DecodedValue) -> Result(String, lexicon.ValueFailure) { case value.value {
  GraphJson(raw) -> encode_graph_json(value.type_id, context, raw)
'''
    source += ''.join(f'  C{i}(v) -> lexicon.encode_{function}(context, v)\n' for i, (_, function) in enumerate(rows))
    source += '} }\npub fn decode(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode(context, wire) }\npub fn decode_with_defaults(codec: Codec, context: lexicon.Context, wire: String) -> Result(DecodedValue, lexicon.ValueFailure) { codec.decode_with_defaults(context, wire) }\npub fn codec_descriptor(codec: Codec) -> TypeDescriptor { codec.descriptor }\npub fn decoded_type_id(value: DecodedValue) -> String { value.type_id }\n'
    source += 'pub const type_ids: List(String) = [\n' + ''.join(f'  {gleam_quote(n["id"])},\n' for n in signature['nodes']) + ']\n'
    source += 'pub fn definition_type_ids(identity: String) -> List(String) { ffi_definition_type_ids(identity) }\n'
    return source + GLEAM_PROFILE + gleam_generation()


def emit_all(adapter_bytes: bytes, signature_bytes: bytes, sources: dict[str, str], exchange_bytes: bytes, basis_bytes: bytes, selection: dict | None = None) -> tuple[dict[str, str], dict]:
    adapter, signature, exchange, basis = json.loads(adapter_bytes), json.loads(signature_bytes), json.loads(exchange_bytes), json.loads(basis_bytes)
    if exchange["schema"] != "ncoh-checked-generation@5" or exchange["signatures"] != signature or exchange["basis"] != basis:
        raise ValueError("profile exchange/signature mismatch")
    if adapter['schema'] != 'atproto-adapter-library@1' or signature['schema'] != 'ncoh-type-signatures@1':
        raise ValueError('adapter/signature schema mismatch')
    if any(adapter[key] != signature[key] for key in ('identity', 'revision')):
        raise ValueError('adapter/signature identity or revision mismatch')
    mappings = public_mappings(sources)
    all_ids = {node['id'] for node in signature['nodes']}
    noncodec = {item['marker_type']: 'permission-set Unit marker' for item in adapter['permission_sets']}
    for node in signature['nodes']:
        if node['shape']['tag'] == 'Opaque':
            noncodec[node['id']] = 'opaque type without value codec'
    codec_ids = sorted(all_ids - noncodec.keys())
    counts = {
        language: {
            'types': len(all_ids),
            'materialized': len(mapping),
            'codecs': len(codec_ids),
            'non_codecs': len(noncodec),
        }
        for language, mapping in mappings.items()
    }
    gleam_types = dict(re.findall(r'pub fn decode_(\w+)\([^)]*\) -> Result\((\w+), ValueFailure\)', sources["gleam"]))
    if set(mappings["gleam"].values()) - gleam_types.keys():
        raise ValueError("Gleam public decode return type mapping is incomplete")
    refresh_ops = refresh_operations_from_selection(selection)
    return {
        'python': emit_python(refresh_ops),
        'typescript': emit_typescript(refresh_ops),
        'rust': emit_rust(mappings['rust'], noncodec, refresh_ops),
        'java': emit_java(refresh_ops),
        'gleam': emit_gleam(signature, mappings['gleam'], noncodec, gleam_types, refresh_ops),
    }, counts
