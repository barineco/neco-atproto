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
struct GraphIndex {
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
fn parse_origin(value: &Value) -> Origin {
    let source = &value["source"];
    Origin {
        source: SourceIdentity {
            repository: source["repository"].as_str().unwrap_or_default().to_owned(),
            revision: source["revision"].as_str().unwrap_or_default().to_owned(),
            path: source["path"].as_str().unwrap_or_default().to_owned(),
            content_digest: source["content_digest"].as_str().unwrap_or_default().to_owned(),
        },
        locator: value["locator"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
    }
}
fn resolve_origins(
    identity: &str,
    types: &std::collections::BTreeMap<String, Value>,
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
    if shape["tag"].as_str() == Some("Alias") {
        if let Some(target) = shape["fields"]["target"].as_str() {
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
fn graph_index() -> &'static GraphIndex {
    static INDEX: std::sync::OnceLock<GraphIndex> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let graph_doc: Value = serde_json::from_str(graph_document_json()).expect("embedded lexicon graph JSON");
        let sig = &graph_doc["signatures"];
        let adapter_doc: Value = serde_json::from_str(adapter_json()).expect("embedded adapter library JSON");
        let mut descriptors = std::collections::BTreeMap::new();
        let mut types = std::collections::BTreeMap::new();
        let mut type_ids_vec = Vec::new();
        let mut non_codecs = std::collections::BTreeMap::new();
        if let Some(sets) = adapter_doc["permission_sets"].as_array() {
            for item in sets {
                if let Some(marker) = item["marker_type"].as_str() {
                    non_codecs.insert(leak_str(marker.to_owned()), "permission-set Unit marker");
                }
            }
        }
        if let Some(nodes) = sig["nodes"].as_array() {
            for node in nodes {
                let id_str = node["id"].as_str().unwrap_or_default().to_owned();
                let shape = &node["shape"];
                let kind_str = shape["tag"].as_str().unwrap_or_default().to_owned();
                if kind_str == "Opaque" {
                    non_codecs.insert(leak_str(id_str.clone()), "opaque type without value codec");
                }
                let field_names = if kind_str == "Product" {
                    leak_str_slice(
                        shape["value"]["fields"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|field| field["wire_name"].as_str().map(str::to_owned))
                            .collect(),
                    )
                } else {
                    &[]
                };
                let wire_tags = if kind_str == "TaggedUnion" {
                    leak_str_slice(
                        shape["value"]["branches"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|branch| branch["selector"]["tag"].as_str() == Some("InternalTag"))
                            .filter_map(|branch| branch["wire_tag"].as_str().map(str::to_owned))
                            .collect(),
                    )
                } else if kind_str == "Sealed" {
                    match shape["fields"]["tag"].as_str() {
                        Some(tag) => leak_str_slice(vec![tag.to_owned()]),
                        None => &[],
                    }
                } else {
                    &[]
                };
                let encoding = if kind_str == "RawBody" {
                    shape["fields"]["encoding"].as_str().map(|s| leak_str(s.to_owned()))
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
        if let Some(prov) = sig["provenance"].as_array() {
            for binding in prov {
                let tag = binding["target"]["tag"].as_str().unwrap_or_default();
                let target = binding["target"]["value"].as_str().unwrap_or_default().to_owned();
                let list: Vec<Origin> = binding["origins"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(parse_origin)
                    .collect();
                if tag == "Type" {
                    type_origins.insert(target, list);
                } else if tag == "Definition" {
                    def_origins.insert(target, list);
                }
            }
        }
        let mut associations: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
        if let Some(defs) = sig["definitions"].as_array() {
            for def in defs {
                let def_id = def["id"].as_str().unwrap_or_default().to_owned();
                let shape = &def["shape"];
                let mut ids = Vec::new();
                match shape["tag"].as_str() {
                    Some("Value" | "Message") => {
                        if let Some(tid) = shape["value"].as_str() {
                            ids.push(tid.to_owned());
                        }
                    }
                    Some("Operation") => {
                        for port in shape["value"]["inputs"].as_array().into_iter().flatten() {
                            if let Some(tid) = port["contract"]["type_id"].as_str() {
                                ids.push(tid.to_owned());
                            }
                        }
                        for outcome in shape["value"]["outcomes"].as_array().into_iter().flatten() {
                            for port in outcome["value_ports"].as_array().into_iter().flatten() {
                                if let Some(tid) = port["contract"]["type_id"].as_str() {
                                    ids.push(tid.to_owned());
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
        let metadata_value = serde_json::json!({
            "groups": sig["groups"],
            "annotations": sig["annotations"],
            "definitions": sig["definitions"],
        });
        let metadata_json = leak_str(serde_json::to_string(&metadata_value).expect("metadata JSON"));
        let type_ids = Box::leak(type_ids_vec.into_boxed_slice());
        GraphIndex {
            descriptors,
            origins,
            non_codecs,
            type_ids,
            metadata_json,
        }
    })
}
pub fn type_descriptor(type_id: &str) -> Option<TypeDescriptor> {
    graph_index().descriptors.get(type_id).copied()
}
pub fn origins_for(type_id: &str) -> Vec<Origin> {
    graph_index().origins.get(type_id).cloned().unwrap_or_default()
}
pub fn type_ids() -> &'static [&'static str] {
    graph_index().type_ids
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
