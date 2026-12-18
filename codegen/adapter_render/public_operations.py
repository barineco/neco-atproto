from __future__ import annotations

import json
import re

KINDS = frozenset(('Boolean', 'Integer', 'Decimal', 'String', 'Bytes', 'Product', 'Array', 'Alias', 'TaggedUnion', 'Unknown', 'Sealed', 'Never', 'Unit', 'RawBody', 'Opaque'))


def quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def compact(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def gleam_quote(value: str) -> str:
    escapes = {'\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t'}
    return '"' + ''.join(escapes.get(c, f'\\u{{{ord(c):x}}}' if ord(c) < 32 or ord(c) == 127 else c) for c in value) + '"'


def descriptors(signature: dict) -> dict[str, dict]:
    values = {}
    for node in signature['nodes']:
        shape = node['shape']
        kind = shape['tag']
        if kind not in KINDS:
            raise ValueError('unknown signature shape: ' + kind)
        values[node['id']] = {
            'type_id': node['id'],
            'kind': kind,
            'field_names': [field['wire_name'] for field in shape['value']['fields']] if kind == 'Product' else [],
            'wire_tags': [branch['wire_tag'] for branch in shape['value']['branches'] if branch['selector']['tag'] == 'InternalTag'] if kind == 'TaggedUnion' else [shape['fields']['tag']] if kind == 'Sealed' else [],
            'encoding': shape['fields']['encoding'] if kind == 'RawBody' else None,
        }
    return values


def origins(signature: dict) -> dict[str, list]:
    types = {node['id']: node['shape'] for node in signature['nodes']}
    type_origins = {binding['target']['value']: binding['origins'] for binding in signature['provenance'] if binding['target']['tag'] == 'Type'}
    definitions = {binding['target']['value']: binding['origins'] for binding in signature['provenance'] if binding['target']['tag'] == 'Definition'}
    associations: dict[str, list[str]] = {}
    for definition in signature['definitions']:
        shape = definition['shape']
        ids = (
            [shape['value']]
            if shape['tag'] in ('Value', 'Message')
            else [port['contract']['type_id'] for port in shape['value']['inputs']]
            + [port['contract']['type_id'] for outcome in shape['value']['outcomes'] for port in outcome['value_ports']]
            if shape['tag'] == 'Operation'
            else []
        )
        for identity in ids:
            associations.setdefault(identity, []).append(definition['id'])

    def resolve(identity: str, seen: frozenset[str]) -> list:
        if identity in seen or identity not in types:
            return []
        if type_origins.get(identity):
            return type_origins[identity]
        shape = types[identity]
        if shape['tag'] == 'Alias':
            resolved = resolve(shape['fields']['target'], seen | {identity})
            if resolved:
                return resolved
        values = []
        for definition in associations.get(identity, []):
            for origin in definitions.get(definition, []):
                if origin not in values:
                    values.append(origin)
        return values

    return {identity: resolve(identity, frozenset()) for identity in types}


def java_public_names(source: str) -> dict[str, str]:
    pairs = re.findall(r'value\.put\(("(?:[^"\\]|\\.)*"),new Codec<([^>]+)>', source)
    if pairs:
        return {json.loads(identity): name for identity, name in pairs}
    return {json.loads(identity): json.loads(name) for identity, name in re.findall(r'value\.put\(("(?:[^"\\]|\\.)*"),("(?:[^"\\]|\\.)*")\);', source)}


def python_operations() -> str:
    return '''@dataclass(frozen=True)
class TypeDescriptor:
    type_id: str
    kind: str
    field_names: tuple[str, ...]
    wire_tags: tuple[str, ...]
    encoding: str | None

def _build_descriptors(signature: dict) -> dict[str, TypeDescriptor]:
    values: dict[str, TypeDescriptor] = {}
    for node in signature["nodes"]:
        shape = node["shape"]
        kind = shape["tag"]
        field_names = tuple(field["wire_name"] for field in shape["value"]["fields"]) if kind == "Product" else ()
        if kind == "TaggedUnion":
            wire_tags = tuple(branch["wire_tag"] for branch in shape["value"]["branches"] if branch["selector"]["tag"] == "InternalTag")
        elif kind == "Sealed":
            wire_tags = (shape["fields"]["tag"],)
        else:
            wire_tags = ()
        encoding = shape["fields"]["encoding"] if kind == "RawBody" else None
        values[node["id"]] = TypeDescriptor(node["id"], kind, field_names, wire_tags, encoding)
    return values

def _build_origins(signature: dict) -> dict[str, tuple[Origin, ...]]:
    types = {node["id"]: node["shape"] for node in signature["nodes"]}
    type_origins = {binding["target"]["value"]: binding["origins"] for binding in signature["provenance"] if binding["target"]["tag"] == "Type"}
    def_origins = {binding["target"]["value"]: binding["origins"] for binding in signature["provenance"] if binding["target"]["tag"] == "Definition"}
    associations: dict[str, list[str]] = {}
    for definition in signature["definitions"]:
        shape = definition["shape"]
        if shape["tag"] in ("Value", "Message"):
            ids = [shape["value"]]
        elif shape["tag"] == "Operation":
            ids = [port["contract"]["type_id"] for port in shape["value"]["inputs"]] + [port["contract"]["type_id"] for outcome in shape["value"]["outcomes"] for port in outcome["value_ports"]]
        else:
            ids = []
        for identity in ids:
            associations.setdefault(identity, []).append(definition["id"])
    memo: dict[str, tuple[Origin, ...]] = {}
    def resolve(identity: str, seen: frozenset[str]) -> tuple[Origin, ...]:
        if identity in memo:
            return memo[identity]
        if identity in seen or identity not in types:
            return ()
        direct = type_origins.get(identity)
        if direct:
            result = tuple(direct)
            memo[identity] = result
            return result
        shape = types[identity]
        if shape["tag"] == "Alias":
            resolved = resolve(shape["fields"]["target"], seen | {identity})
            if resolved:
                memo[identity] = resolved
                return resolved
        values: list[Origin] = []
        for definition in associations.get(identity, ()):
            for origin in def_origins.get(definition, ()):
                if origin not in values:
                    values.append(origin)
        result = tuple(values)
        memo[identity] = result
        return result
    return {identity: resolve(identity, frozenset()) for identity in types}

TYPE_DESCRIPTORS: dict[str, TypeDescriptor] = _build_descriptors(SIGNATURE_LIBRARY)
ORIGINS: dict[str, tuple[Origin, ...]] = _build_origins(SIGNATURE_LIBRARY)

def type_descriptor(type_id: str) -> TypeDescriptor | None:
    return TYPE_DESCRIPTORS.get(type_id)

def origins_for(type_id: str) -> tuple[Origin, ...]:
    return ORIGINS.get(type_id, ())

'''


def typescript_operations() -> str:
    return '''export interface TypeDescriptor { readonly type_id: string; readonly kind: string; readonly field_names: readonly string[]; readonly wire_tags: readonly string[]; readonly encoding: string | null; }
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
'''


def rust_operations() -> str:
    return '''#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeDescriptor { pub type_id: &'static str, pub kind: &'static str, pub field_names: &'static [&'static str], pub wire_tags: &'static [&'static str], pub encoding: Option<&'static str> }
#[derive(Clone)]
pub(crate) struct GraphIndex {
    descriptors: std::collections::BTreeMap<&'static str, TypeDescriptor>,
    origins: std::collections::BTreeMap<&'static str, Vec<Origin>>,
    non_codecs: std::collections::BTreeMap<&'static str, &'static str>,
    type_ids: &'static [&'static str],
    metadata_json: &'static str,
}
fn leak_str(value: String) -> &'static str {
    Box::leak(value.into_boxed_str())
}
fn leak_str_slice(values: Vec<String>) -> &'static [&'static str] {
    let leaked: Vec<&'static str> = values.into_iter().map(leak_str).collect();
    Box::leak(leaked.into_boxed_slice())
}
pub(crate) fn parse_origin(value: &rt::JsonValue) -> Result<Origin, AdapterLoadFailure> {
    let source = json_field(value, "source").ok_or(AdapterLoadFailure::MissingOriginField("source"))?;
    let repository = json_field(source, "repository").and_then(json_str).ok_or(AdapterLoadFailure::MissingOriginField("repository"))?.to_owned();
    let revision = json_field(source, "revision").and_then(json_str).ok_or(AdapterLoadFailure::MissingOriginField("revision"))?.to_owned();
    let path = json_field(source, "path").and_then(json_str).ok_or(AdapterLoadFailure::MissingOriginField("path"))?.to_owned();
    let content_digest = json_field(source, "content_digest").and_then(json_str).ok_or(AdapterLoadFailure::MissingOriginField("content_digest"))?.to_owned();
    let locator_items = json_field(value, "locator").and_then(json_arr).ok_or(AdapterLoadFailure::MissingOriginField("locator"))?;
    let mut locator = Vec::with_capacity(locator_items.len());
    for item in locator_items {
        let text = json_str(item).ok_or(AdapterLoadFailure::MissingOriginField("locator"))?;
        locator.push(text.to_owned());
    }
    Ok(Origin {
        source: SourceIdentity {
            repository,
            revision,
            path,
            content_digest,
        },
        locator,
    })
}
fn resolve_origins(
    identity: &str,
    types: &std::collections::BTreeMap<String, rt::JsonValue>,
    type_origins: &std::collections::BTreeMap<String, Vec<Origin>>,
    def_origins: &std::collections::BTreeMap<String, Vec<Origin>>,
    associations: &std::collections::BTreeMap<String, Vec<String>>,
    seen: &mut std::collections::BTreeSet<String>,
) -> Vec<Origin> {
    if !seen.insert(identity.to_owned()) {
        return Vec::new();
    }
    let Some(shape) = types.get(identity) else {
        return Vec::new();
    };
    if let Some(direct) = type_origins.get(identity) {
        if !direct.is_empty() {
            return direct.clone();
        }
    }
    if json_field(shape, "tag").and_then(json_str) == Some("Alias") {
        if let Some(target) = json_field(shape, "fields").and_then(|f| json_field(f, "target")).and_then(json_str) {
            let resolved = resolve_origins(target, types, type_origins, def_origins, associations, seen);
            if !resolved.is_empty() {
                return resolved;
            }
        }
    }
    let mut values: Vec<Origin> = Vec::new();
    if let Some(defs) = associations.get(identity) {
        for def_id in defs {
            if let Some(origins) = def_origins.get(def_id) {
                for origin in origins {
                    if !values.iter().any(|existing| {
                        existing.locator == origin.locator
                            && existing.source.repository == origin.source.repository
                            && existing.source.revision == origin.source.revision
                            && existing.source.path == origin.source.path
                            && existing.source.content_digest == origin.source.content_digest
                    }) {
                        values.push(origin.clone());
                    }
                }
            }
        }
    }
    values
}
pub(crate) fn graph_index_from(bytes: &[u8]) -> Result<GraphIndex, AdapterLoadFailure> {
    let graph_text = std::str::from_utf8(bytes).map_err(|source| AdapterLoadFailure::Json {
        resource: "lexicon.graph.json.gz",
        source: crate::json_failure::JsonFailure::from_utf8(source),
    })?;
    let graph_doc = necoherence::exact_json::parse_json_text(graph_text).map_err(|source| AdapterLoadFailure::Json {
        resource: "lexicon.graph.json.gz",
        source: crate::json_failure::JsonFailure::from_syntax(source),
    })?;
    let null_value = rt::JsonValue::Null;
    let sig = json_field(&graph_doc, "signatures").unwrap_or(&null_value);
    let adapter_doc = necoherence::exact_json::parse_json_text(adapter_json()?).map_err(|source| AdapterLoadFailure::Json {
        resource: "adapter_library.json.gz",
        source: crate::json_failure::JsonFailure::from_syntax(source),
    })?;
    let mut descriptors = std::collections::BTreeMap::new();
    let mut types = std::collections::BTreeMap::new();
    let mut type_ids_vec = Vec::new();
    let mut non_codecs = std::collections::BTreeMap::new();
    if let Some(sets) = json_field(&adapter_doc, "permission_sets").and_then(json_arr) {
        for item in sets {
            if let Some(marker) = json_field(item, "marker_type").and_then(json_str) {
                non_codecs.insert(leak_str(marker.to_owned()), "permission-set Unit marker");
            }
        }
    }
    if let Some(nodes) = json_field(sig, "nodes").and_then(json_arr) {
        for node in nodes {
            let id_str = match json_field(node, "id").and_then(json_str) {
                Some(id) => id.to_owned(),
                None => String::new(),
            };
            let shape = json_field(node, "shape").unwrap_or(&null_value);
            let kind_str = match json_field(shape, "tag").and_then(json_str) {
                Some(tag) => tag.to_owned(),
                None => String::new(),
            };
            if kind_str == "Opaque" {
                non_codecs.insert(leak_str(id_str.clone()), "opaque type without value codec");
            }
            let field_names = if kind_str == "Product" {
                let mut names = Vec::new();
                if let Some(fields) = json_field(shape, "value").and_then(|v| json_field(v, "fields")).and_then(json_arr) {
                    for field in fields {
                        if let Some(name) = json_field(field, "wire_name").and_then(json_str) {
                            names.push(name.to_owned());
                        }
                    }
                }
                leak_str_slice(names)
            } else {
                &[]
            };
            let wire_tags = if kind_str == "TaggedUnion" {
                let mut tags = Vec::new();
                if let Some(branches) = json_field(shape, "value").and_then(|v| json_field(v, "branches")).and_then(json_arr) {
                    for branch in branches {
                        if json_field(branch, "selector").and_then(|s| json_field(s, "tag")).and_then(json_str) == Some("InternalTag") {
                            if let Some(tag) = json_field(branch, "wire_tag").and_then(json_str) {
                                tags.push(tag.to_owned());
                            }
                        }
                    }
                }
                leak_str_slice(tags)
            } else if kind_str == "Sealed" {
                match json_field(shape, "fields").and_then(|f| json_field(f, "tag")).and_then(json_str) {
                    Some(tag) => leak_str_slice(vec![tag.to_owned()]),
                    None => &[],
                }
            } else {
                &[]
            };
            let encoding = if kind_str == "RawBody" {
                json_field(shape, "fields").and_then(|f| json_field(f, "encoding")).and_then(json_str).map(|s| leak_str(s.to_owned()))
            } else {
                None
            };
            let id_leaked = leak_str(id_str.clone());
            let kind_leaked = leak_str(kind_str);
            type_ids_vec.push(id_leaked);
            descriptors.insert(
                id_leaked,
                TypeDescriptor {
                    type_id: id_leaked,
                    kind: kind_leaked,
                    field_names,
                    wire_tags,
                    encoding,
                },
            );
            types.insert(id_str, shape.clone());
        }
    }
    let mut type_origins = std::collections::BTreeMap::new();
    let mut def_origins = std::collections::BTreeMap::new();
    if let Some(prov) = json_field(sig, "provenance").and_then(json_arr) {
        for binding in prov {
            let target_obj = json_field(binding, "target").unwrap_or(&null_value);
            let tag = json_field(target_obj, "tag").and_then(json_str);
            let target = match json_field(target_obj, "value").and_then(json_str) {
                Some(value) => value.to_owned(),
                None => String::new(),
            };
            let mut list: Vec<Origin> = Vec::new();
            if let Some(items) = json_field(binding, "origins").and_then(json_arr) {
                for item in items {
                    list.push(parse_origin(item)?);
                }
            }
            match tag {
                Some("Type") => {
                    type_origins.insert(target, list);
                }
                Some("Definition") => {
                    def_origins.insert(target, list);
                }
                _ => {}
            }
        }
    }
    let mut associations: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    if let Some(defs) = json_field(sig, "definitions").and_then(json_arr) {
        for def in defs {
            let def_id = match json_field(def, "id").and_then(json_str) {
                Some(id) => id.to_owned(),
                None => String::new(),
            };
            let shape = json_field(def, "shape").unwrap_or(&null_value);
            let mut ids = Vec::new();
            match json_field(shape, "tag").and_then(json_str) {
                Some("Value" | "Message") => {
                    if let Some(tid) = json_field(shape, "value").and_then(json_str) {
                        ids.push(tid.to_owned());
                    }
                }
                Some("Operation") => {
                    if let Some(value) = json_field(shape, "value") {
                        if let Some(inputs) = json_field(value, "inputs").and_then(json_arr) {
                            for port in inputs {
                                if let Some(tid) = json_field(port, "contract").and_then(|c| json_field(c, "type_id")).and_then(json_str) {
                                    ids.push(tid.to_owned());
                                }
                            }
                        }
                        if let Some(outcomes) = json_field(value, "outcomes").and_then(json_arr) {
                            for outcome in outcomes {
                                if let Some(ports) = json_field(outcome, "value_ports").and_then(json_arr) {
                                    for port in ports {
                                        if let Some(tid) = json_field(port, "contract").and_then(|c| json_field(c, "type_id")).and_then(json_str) {
                                            ids.push(tid.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
            for tid in ids {
                associations.entry(tid).or_default().push(def_id.clone());
            }
        }
    }
    let mut origins = std::collections::BTreeMap::new();
    for &id_leaked in &type_ids_vec {
        let mut seen = std::collections::BTreeSet::new();
        let resolved = resolve_origins(id_leaked, &types, &type_origins, &def_origins, &associations, &mut seen);
        origins.insert(id_leaked, resolved);
    }
    let metadata_value = rt::JsonValue::Obj(vec![
        ("groups".to_owned(), json_field(sig, "groups").cloned().unwrap_or(rt::JsonValue::Null)),
        ("annotations".to_owned(), json_field(sig, "annotations").cloned().unwrap_or(rt::JsonValue::Null)),
        ("definitions".to_owned(), json_field(sig, "definitions").cloned().unwrap_or(rt::JsonValue::Null)),
    ]);
    let metadata_json = leak_str(rt::encode_json(&metadata_value).map_err(|err| AdapterLoadFailure::Generation(std::sync::Arc::new(err)))?);
    let type_ids = Box::leak(type_ids_vec.into_boxed_slice());
    Ok(GraphIndex {
        descriptors,
        origins,
        non_codecs,
        type_ids,
        metadata_json,
    })
}
fn graph_index() -> Result<&'static GraphIndex, AdapterLoadFailure> {
    static INDEX: std::sync::OnceLock<Result<GraphIndex, AdapterLoadFailure>> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| graph_index_from(graph_document_json()?.as_bytes())).as_ref().map_err(Clone::clone)
}
pub fn type_descriptor(type_id: &str) -> Result<Option<TypeDescriptor>, AdapterLoadFailure> {
    Ok(graph_index()?.descriptors.get(type_id).copied())
}
pub fn origins_for(type_id: &str) -> Result<Vec<Origin>, AdapterLoadFailure> {
    Ok(match graph_index()?.origins.get(type_id) {
        Some(origins) => origins.clone(),
        None => Vec::new(),
    })
}
pub fn type_ids() -> Result<&'static [&'static str], AdapterLoadFailure> {
    Ok(graph_index()?.type_ids)
}
'''


def java_operations() -> str:
    return '''    public record TypeDescriptor(String typeId, String kind, List<String> field_names, List<String> wire_tags, Optional<String> encoding) {}
    public record SourceIdentity(String repository, String revision, String path, String content_digest) {
        static SourceIdentity from(WireValue value) { return new SourceIdentity(string(value,"repository"),string(value,"revision"),string(value,"path"),string(value,"content_digest")); }
    }
    public record Origin(SourceIdentity source, List<String> locator) {
        static Origin from(WireValue value) { return new Origin(SourceIdentity.from(field(value,"source")),strings(value,"locator")); }
    }
    private static List<String> strings(WireValue value, String key) { return items(value,key).stream().map(item -> ((StringValue)item).value()).toList(); }
    private static final Map<String,TypeDescriptor> TYPE_DESCRIPTORS = descriptorMap();
    private static Map<String,TypeDescriptor> descriptorMap() {
        Map<String,TypeDescriptor> values = new LinkedHashMap<>();
        for (WireValue node : items(SIGNATURE_LIBRARY, "nodes")) {
            String id = string(node, "id");
            WireValue shape = field(node, "shape");
            String kind = string(shape, "tag");
            List<String> fieldNames = kind.equals("Product")
                ? items(field(shape, "value"), "fields").stream().map(f -> string(f, "wire_name")).toList()
                : List.of();
            List<String> wireTags;
            if (kind.equals("TaggedUnion")) {
                wireTags = items(field(shape, "value"), "branches").stream()
                    .filter(b -> string(field(b, "selector"), "tag").equals("InternalTag"))
                    .map(b -> string(b, "wire_tag"))
                    .toList();
            } else if (kind.equals("Sealed")) {
                wireTags = List.of(string(field(shape, "fields"), "tag"));
            } else {
                wireTags = List.of();
            }
            Optional<String> encoding = Optional.empty();
            if (kind.equals("RawBody")) {
                WireValue enc = field(field(shape, "fields"), "encoding");
                if (enc instanceof StringValue sv) encoding = Optional.of(sv.value());
            }
            values.put(id, new TypeDescriptor(id, kind, fieldNames, wireTags, encoding));
        }
        return Collections.unmodifiableMap(values);
    }
    private static final Map<String,List<Origin>> ORIGINS = originMap();
    private static List<Origin> resolveOrigins(
            String id,
            Map<String,WireValue> types,
            Map<String,List<Origin>> typeOrigins,
            Map<String,List<Origin>> defOrigins,
            Map<String,List<String>> associations,
            Set<String> seen,
            Map<String,List<Origin>> memo) {
        List<Origin> cached = memo.get(id);
        if (cached != null) return cached;
        if (!seen.add(id) || !types.containsKey(id)) return List.of();
        List<Origin> direct = typeOrigins.get(id);
        if (direct != null && !direct.isEmpty()) {
            memo.put(id, direct);
            return direct;
        }
        WireValue shape = types.get(id);
        if (string(shape, "tag").equals("Alias")) {
            List<Origin> resolved = resolveOrigins(string(field(shape, "fields"), "target"), types, typeOrigins, defOrigins, associations, new HashSet<>(seen), memo);
            if (!resolved.isEmpty()) {
                memo.put(id, resolved);
                return resolved;
            }
        }
        List<Origin> collected = new ArrayList<>();
        for (String defId : associations.getOrDefault(id, List.of())) {
            for (Origin origin : defOrigins.getOrDefault(defId, List.of())) {
                if (!collected.contains(origin)) collected.add(origin);
            }
        }
        List<Origin> result = List.copyOf(collected);
        memo.put(id, result);
        return result;
    }
    private static Map<String,List<Origin>> originMap() {
        Map<String,WireValue> types = new LinkedHashMap<>();
        for (WireValue node : items(SIGNATURE_LIBRARY, "nodes")) types.put(string(node, "id"), field(node, "shape"));
        Map<String,List<Origin>> typeOrigins = new LinkedHashMap<>();
        Map<String,List<Origin>> defOrigins = new LinkedHashMap<>();
        for (WireValue binding : items(SIGNATURE_LIBRARY, "provenance")) {
            WireValue target = field(binding, "target");
            String tag = string(target, "tag");
            if (tag.equals("Type")) typeOrigins.put(string(target, "value"), items(binding, "origins").stream().map(Origin::from).toList());
            else if (tag.equals("Definition")) defOrigins.put(string(target, "value"), items(binding, "origins").stream().map(Origin::from).toList());
        }
        Map<String,List<String>> associations = new LinkedHashMap<>();
        for (WireValue def : items(SIGNATURE_LIBRARY, "definitions")) {
            String defId = string(def, "id");
            WireValue shape = field(def, "shape");
            String tag = string(shape, "tag");
            List<String> ids = new ArrayList<>();
            if (tag.equals("Value") || tag.equals("Message")) ids.add(string(shape, "value"));
            else if (tag.equals("Operation")) {
                WireValue op = field(shape, "value");
                for (WireValue port : items(op, "inputs")) ids.add(string(field(port, "contract"), "type_id"));
                for (WireValue outcome : items(op, "outcomes")) for (WireValue port : items(outcome, "value_ports")) ids.add(string(field(port, "contract"), "type_id"));
            }
            for (String tid : ids) associations.computeIfAbsent(tid, ignored -> new ArrayList<>()).add(defId);
        }
        Map<String,List<Origin>> memo = new LinkedHashMap<>();
        Map<String,List<Origin>> values = new LinkedHashMap<>();
        for (String id : types.keySet()) {
            values.put(id, resolveOrigins(id, types, typeOrigins, defOrigins, associations, new HashSet<>(), memo));
        }
        return Collections.unmodifiableMap(values);
    }
    public static Optional<TypeDescriptor> type_descriptor(String typeId) { return Optional.ofNullable(TYPE_DESCRIPTORS.get(typeId)); }
    public static List<Origin> origins_for(String typeId) { return ORIGINS.getOrDefault(typeId,List.of()); }
'''


def gleam_operations() -> str:
    return '''pub type TypeDescriptor { TypeDescriptor(type_id: String, kind: String, field_names: List(String), wire_tags: List(String), encoding: Option(String)) }
pub type SourceIdentity { SourceIdentity(repository: String, revision: String, path: String, content_digest: String) }
pub type Origin { Origin(source: SourceIdentity, locator: List(String)) }
@external(erlang, "adapter_ffi", "type_descriptor")
fn ffi_type_descriptor(type_id: String) -> Result(#(String, String, List(String), List(String), Result(String, Nil)), Nil)
@external(erlang, "adapter_ffi", "origins_for")
fn ffi_origins_for(type_id: String) -> List(#(#(String, String, String, String), List(String)))
pub fn type_descriptor(type_id: String) -> Option(TypeDescriptor) {
  case ffi_type_descriptor(type_id) {
    Ok(#(tid, kind, fields, tags, enc)) -> Some(TypeDescriptor(tid, kind, fields, tags, option.from_result(enc)))
    Error(_) -> None
  }
}
pub fn origins_for(type_id: String) -> List(Origin) {
  list.map(ffi_origins_for(type_id), fn(item) {
    let #(#(repo, rev, path, digest), locator) = item
    Origin(SourceIdentity(repo, rev, path, digest), locator)
  })
}
'''
