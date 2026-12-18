import { readFileSync } from "node:fs";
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
export interface TypeDescriptor { readonly type_id: string; readonly kind: string; readonly field_names: readonly string[]; readonly wire_tags: readonly string[]; readonly encoding: string | null; }
interface RawSignatureDocument {
  readonly nodes: readonly { readonly id: string; readonly shape: any }[];
  readonly provenance: readonly { readonly target: { readonly tag: string; readonly value: string }; readonly origins: readonly Origin[] }[];
  readonly groups: readonly S.DefinitionGroup[];
  readonly annotations: readonly S.Annotation[];
  readonly definitions: readonly S.SignatureDefinition[];
}
function buildDescriptors(sig: RawSignatureDocument): Readonly<Record<string, TypeDescriptor>> {
  const values: Record<string, TypeDescriptor> = {};
  for (const node of sig.nodes) {
    const shape = node.shape;
    const kind: string = shape.tag;
    const field_names: readonly string[] = kind === "Product" ? shape.value.fields.map((field: any) => field.wire_name) : [];
    const wire_tags: readonly string[] = kind === "TaggedUnion"
      ? shape.value.branches.filter((branch: any) => branch.selector.tag === "InternalTag").map((branch: any) => branch.wire_tag)
      : kind === "Sealed"
      ? [shape.fields.tag]
      : [];
    const encoding: string | null = kind === "RawBody" ? shape.fields.encoding : null;
    values[node.id] = { type_id: node.id, kind, field_names, wire_tags, encoding };
  }
  return values;
}
function originKey(origin: Origin): string {
  return JSON.stringify(origin);
}
function buildOrigins(sig: RawSignatureDocument): Readonly<Record<string, readonly Origin[]>> {
  const types = new Map<string, any>(sig.nodes.map(node => [node.id, node.shape]));
  const typeOrigins = new Map<string, readonly Origin[]>();
  const defOrigins = new Map<string, readonly Origin[]>();
  for (const binding of sig.provenance) {
    if (binding.target.tag === "Type") typeOrigins.set(binding.target.value, binding.origins);
    else if (binding.target.tag === "Definition") defOrigins.set(binding.target.value, binding.origins);
  }
  const associations = new Map<string, string[]>();
  for (const definition of sig.definitions as readonly any[]) {
    const shape = definition.shape;
    const ids: string[] = shape.tag === "Value" || shape.tag === "Message"
      ? [shape.value]
      : shape.tag === "Operation"
      ? [
          ...shape.value.inputs.map((port: any) => port.contract.type_id),
          ...shape.value.outcomes.flatMap((outcome: any) => outcome.value_ports.map((port: any) => port.contract.type_id)),
        ]
      : [];
    for (const id of ids) {
      const list = associations.get(id);
      if (list) list.push(definition.id);
      else associations.set(id, [definition.id]);
    }
  }
  const memo = new Map<string, readonly Origin[]>();
  function resolve(id: string, seen: ReadonlySet<string>): readonly Origin[] {
    const cached = memo.get(id);
    if (cached !== undefined) return cached;
    if (seen.has(id) || !types.has(id)) return [];
    const direct = typeOrigins.get(id);
    if (direct && direct.length > 0) {
      memo.set(id, direct);
      return direct;
    }
    const shape = types.get(id);
    if (shape.tag === "Alias") {
      const nextSeen = new Set(seen);
      nextSeen.add(id);
      const resolved = resolve(shape.fields.target, nextSeen);
      if (resolved.length > 0) {
        memo.set(id, resolved);
        return resolved;
      }
    }
    const collected: Origin[] = [];
    const keys = new Set<string>();
    for (const defId of associations.get(id) ?? []) {
      for (const origin of defOrigins.get(defId) ?? []) {
        const key = originKey(origin);
        if (!keys.has(key)) {
          keys.add(key);
          collected.push(origin);
        }
      }
    }
    memo.set(id, collected);
    return collected;
  }
  const result: Record<string, readonly Origin[]> = {};
  for (const id of types.keys()) {
    result[id] = resolve(id, new Set());
  }
  return result;
}
const typeDescriptors: Readonly<Record<string, TypeDescriptor>> = buildDescriptors(signatureDocument);
const originTable: Readonly<Record<string, readonly Origin[]>> = buildOrigins(signatureDocument);
export function type_descriptor(typeId: string): TypeDescriptor | undefined { return typeDescriptors[typeId]; }
export function origins_for(typeId: string): readonly Origin[] { return originTable[typeId] ?? []; }
export class Codec {
  constructor(readonly type_id: string, private readonly generated: S.SignatureCodec, readonly descriptor: TypeDescriptor) {}
  decode(text: string): V.ExactJson { return this.generated.decode(text); }
  decode_with_defaults(text: string): V.ExactJson { return this.generated.decodeWithDefaults(text); }
  encode(value: V.ExactJson): string { return this.generated.encode(value); }
}
export const profileSignatures = lexiconRuntime.checked.signatures;
export const signatureLibrary = profileSignatures.library;
export function format_defined(name: string): boolean { return profileSignatures.context.format(name) !== undefined; }
export function recognize_format(name: string, text: string): boolean | undefined {
  const rule = profileSignatures.context.format(name);
  return rule === undefined ? undefined : V.recognizeFormat(rule, text, profileSignatures.context.profile.grapheme_rules);
}
export function grapheme_count(text: string): bigint {
  const rules = profileSignatures.context.profile.grapheme_rules;
  if (!rules) throw new V.SemanticEvidenceError("MissingGraphemeRules");
  return V.graphemeLength(rules, text);
}
export function validate_record_key(typeId: string, key: string): string {
  const record = (library.records as readonly { readonly type_id: string; readonly key_rule: string }[]).find(record => record.type_id === typeId);
  if (!record) throw new V.SemanticEvidenceError("RecordType", typeId);
  const rule = record.key_rule;
  const specialized = rule === "any" || (rule === "tid" || rule === "nsid") && recognize_format("key:" + rule, key) === true || rule.startsWith("literal:") && key === rule.slice(8);
  if (recognize_format("record-key", key) !== true || !specialized) throw new V.SemanticEvidenceError("InvalidRecordKey", typeId);
  return key;
}
export interface GraphemeProfile { readonly component: { readonly unicode_version: string; readonly uax29_revision: string; readonly cluster_profile: string }; readonly table_sha256: string; readonly sources: readonly { readonly role: string; readonly origin: Origin }[]; }
export function grapheme_profile(): GraphemeProfile {
  const rules = profileSignatures.library.profile.grapheme_rules;
  if (!rules) throw new V.SemanticEvidenceError("MissingGraphemeRules");
  return { component: rules.component, table_sha256: rules.table_sha256, sources: rules.sources };
}
export const materializationManifest = lexicon.materializationManifest;
export const materializedScopeDigest = lexicon.materializedScopeDigest;
export const materializationRequirement = lexicon.materializationRequirement;
export const lookupDefinition = lexicon.lookupDefinition;
export const initializeWithRequirement = lexicon.initializeWithRequirement;
export function lookupType(targetId: string) { return lexiconRuntime.lookupType(targetId); }
export function validateValue(targetId: string, raw: V.ExactJson) { return lexiconRuntime.validateValue(targetId, raw); }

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
export const refreshAuthOperations: ReadonlySet<string> = new Set(["com.atproto.server.deleteSession", "com.atproto.server.refreshSession"]);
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
