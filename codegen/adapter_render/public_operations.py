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
        values[node['id']] = {'type_id': node['id'], 'kind': kind,
            'field_names': [field['wire_name'] for field in shape['value']['fields']] if kind == 'Product' else [],
            'wire_tags': [branch['wire_tag'] for branch in shape['value']['branches'] if branch['selector']['tag'] == 'InternalTag'] if kind == 'TaggedUnion' else [shape['fields']['tag']] if kind == 'Sealed' else [],
            'encoding': shape['fields']['encoding'] if kind == 'RawBody' else None}
    return values


def origins(signature: dict) -> dict[str, list]:
    types = {node['id']: node['shape'] for node in signature['nodes']}
    type_origins = {binding['target']['value']: binding['origins'] for binding in signature['provenance'] if binding['target']['tag'] == 'Type'}
    definitions = {binding['target']['value']: binding['origins'] for binding in signature['provenance'] if binding['target']['tag'] == 'Definition'}
    associations: dict[str, list[str]] = {}
    for definition in signature['definitions']:
        shape = definition['shape']
        ids = [shape['value']] if shape['tag'] in ('Value', 'Message') else [port['contract']['type_id'] for port in shape['value']['inputs']] + [port['contract']['type_id'] for outcome in shape['value']['outcomes'] for port in outcome['value_ports']] if shape['tag'] == 'Operation' else []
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


def python_operations(signature: dict) -> str:
    declarations = '''@dataclass(frozen=True)
class TypeDescriptor:
    type_id: str
    kind: str
    field_names: tuple[str, ...]
    wire_tags: tuple[str, ...]
    encoding: str | None

TYPE_DESCRIPTORS = {
'''
    for identity, descriptor in descriptors(signature).items():
        declarations += f'    {identity!r}: TypeDescriptor({identity!r}, {descriptor["kind"]!r}, {tuple(descriptor["field_names"])!r}, {tuple(descriptor["wire_tags"])!r}, {descriptor["encoding"]!r}),\n'
    return declarations + '}\nORIGINS = ' + repr({identity: tuple(values) for identity, values in origins(signature).items()}) + '''

def type_descriptor(type_id: str) -> TypeDescriptor | None:
    return TYPE_DESCRIPTORS.get(type_id)

def origins_for(type_id: str) -> tuple[Origin, ...]:
    return ORIGINS.get(type_id, ())

'''


def typescript_operations(signature: dict) -> str:
    return '''export interface TypeDescriptor { readonly type_id: string; readonly kind: string; readonly field_names: readonly string[]; readonly wire_tags: readonly string[]; readonly encoding: string | null; }
''' + 'const typeDescriptors: Readonly<Record<string, TypeDescriptor>> = ' + compact(descriptors(signature)) + ';\nconst originTable: Readonly<Record<string, readonly Origin[]>> = ' + compact(origins(signature)) + ''';
export function type_descriptor(typeId: string): TypeDescriptor | undefined { return typeDescriptors[typeId]; }
export function origins_for(typeId: string): readonly Origin[] { return originTable[typeId] ?? []; }
export class Codec {
  constructor(readonly type_id: string, private readonly generated: S.SignatureCodec, readonly descriptor: TypeDescriptor) {}
  decode(text: string): V.ExactJson { return this.generated.decode(text); }
  decode_with_defaults(text: string): V.ExactJson { return this.generated.decodeWithDefaults(text); }
  encode(value: V.ExactJson): string { return this.generated.encode(value); }
}
'''


def rust_descriptor(descriptor: dict) -> str:
    strings = lambda values: '&[' + ','.join(quote(value) for value in values) + ']'
    encoding = 'None' if descriptor['encoding'] is None else 'Some(' + quote(descriptor['encoding']) + ')'
    return 'TypeDescriptor { type_id: ' + quote(descriptor['type_id']) + ', kind: ' + quote(descriptor['kind']) + ', field_names: ' + strings(descriptor['field_names']) + ', wire_tags: ' + strings(descriptor['wire_tags']) + ', encoding: ' + encoding + ' }'


def rust_operations(signature: dict) -> str:
    result = '''#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeDescriptor { pub type_id: &'static str, pub kind: &'static str, pub field_names: &'static [&'static str], pub wire_tags: &'static [&'static str], pub encoding: Option<&'static str> }
pub fn type_descriptor(type_id: &str) -> Option<TypeDescriptor> { match type_id {
'''
    result += ''.join('    ' + quote(identity) + ' => Some(' + rust_descriptor(descriptor) + '),\n' for identity, descriptor in descriptors(signature).items())
    result += '    _ => None,\n} }\npub fn origins_for(type_id: &str) -> Vec<Origin> { match type_id {\n'
    for identity, values in origins(signature).items():
        records = []
        for origin in values:
            source = 'SourceIdentity { ' + ', '.join(key + ': ' + quote(origin['source'][key]) + '.to_owned()' for key in ('repository', 'revision', 'path', 'content_digest')) + ' }'
            records.append('Origin { source: ' + source + ', locator: vec![' + ', '.join(quote(item) + '.to_owned()' for item in origin['locator']) + '] }')
        result += '    ' + quote(identity) + ' => vec![' + ', '.join(records) + '],\n'
    return result + '    _ => Vec::new(),\n} }\n'


def java_public_names(source: str) -> dict[str, str]:
    return {json.loads(identity): json.loads(name) for identity, name in re.findall(r'value.put\(("(?:[^"\\]|\\.)*"),("(?:[^"\\]|\\.)*")\);', source)}


def java_operations(signature: dict, mapping: dict[str, str], noncodec: dict[str, str]) -> str:
    data = compact({'descriptors': list(descriptors(signature).values()), 'origins': [{'type_id': identity, 'origins': values} for identity, values in origins(signature).items()]})
    pieces = [data[i:i + 6000] for i in range(0, len(data), 6000)]
    result = '''    public record TypeDescriptor(String typeId, String kind, List<String> field_names, List<String> wire_tags, Optional<String> encoding) {}
    public record SourceIdentity(String repository, String revision, String path, String content_digest) {
        static SourceIdentity from(WireValue value) { return new SourceIdentity(string(value,"repository"),string(value,"revision"),string(value,"path"),string(value,"content_digest")); }
    }
    public record Origin(SourceIdentity source, List<String> locator) {
        static Origin from(WireValue value) { return new Origin(SourceIdentity.from(field(value,"source")),strings(value,"locator")); }
    }
    private static List<String> strings(WireValue value, String key) { return items(value,key).stream().map(item -> ((StringValue)item).value()).toList(); }
    private static String typeDataJson() { return String.join("", new String[] {
''' + ',\n'.join('        ' + quote(piece) for piece in pieces) + '''
    }); }
    private static final Map<String,TypeDescriptor> TYPE_DESCRIPTORS = descriptorMap();
    private static Map<String,TypeDescriptor> descriptorMap() {
        Map<String,TypeDescriptor> values = new LinkedHashMap<>();
        for(WireValue item:items(parse(typeDataJson()),"descriptors")) {
            WireValue encoding=field(item,"encoding");
            TypeDescriptor descriptor=new TypeDescriptor(string(item,"type_id"),string(item,"kind"),strings(item,"field_names"),strings(item,"wire_tags"),encoding instanceof StringValue value ? Optional.of(value.value()) : Optional.empty());
            values.put(descriptor.typeId(),descriptor);
        }
        return Collections.unmodifiableMap(values);
    }
    private static final Map<String,List<Origin>> ORIGINS = originMap();
    private static Map<String,List<Origin>> originMap() {
        Map<String,List<Origin>> values = new LinkedHashMap<>();
        for(WireValue item:items(parse(typeDataJson()),"origins")) values.put(string(item,"type_id"),items(item,"origins").stream().map(Origin::from).toList());
        return Collections.unmodifiableMap(values);
    }
    public static Optional<TypeDescriptor> type_descriptor(String typeId) { return Optional.ofNullable(TYPE_DESCRIPTORS.get(typeId)); }
    public static List<Origin> origins_for(String typeId) { return ORIGINS.getOrDefault(typeId,List.of()); }
'''
    return result


def gleam_descriptor(descriptor: dict) -> str:
    strings = lambda values: '[' + ','.join(gleam_quote(value) for value in values) + ']'
    encoding = 'None' if descriptor['encoding'] is None else 'Some(' + gleam_quote(descriptor['encoding']) + ')'
    return 'TypeDescriptor(' + ','.join((gleam_quote(descriptor['type_id']), gleam_quote(descriptor['kind']), strings(descriptor['field_names']), strings(descriptor['wire_tags']), encoding)) + ')'


def gleam_operations(signature: dict) -> str:
    result = '''pub type TypeDescriptor { TypeDescriptor(type_id: String, kind: String, field_names: List(String), wire_tags: List(String), encoding: Option(String)) }
pub type SourceIdentity { SourceIdentity(repository: String, revision: String, path: String, content_digest: String) }
pub type Origin { Origin(source: SourceIdentity, locator: List(String)) }
pub fn type_descriptor(type_id: String) -> Option(TypeDescriptor) { case type_id {
'''
    result += ''.join('  ' + gleam_quote(identity) + ' -> Some(' + gleam_descriptor(descriptor) + ')\n' for identity, descriptor in descriptors(signature).items())
    result += '  _ -> None\n} }\npub fn origins_for(type_id: String) -> List(Origin) { case type_id {\n'
    for identity, values in origins(signature).items():
        records = []
        for origin in values:
            source = 'SourceIdentity(' + ','.join(gleam_quote(origin['source'][key]) for key in ('repository', 'revision', 'path', 'content_digest')) + ')'
            records.append('Origin(' + source + ',[' + ','.join(gleam_quote(item) for item in origin['locator']) + '])')
        result += '  ' + gleam_quote(identity) + ' -> [' + ','.join(records) + ']\n'
    return result + '  _ -> []\n} }\n'
