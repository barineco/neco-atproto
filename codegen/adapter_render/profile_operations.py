from __future__ import annotations


def python_profile() -> str:
    return '''class GraphemeComponent(TypedDict):
    unicode_version: str
    uax29_revision: str
    cluster_profile: str
class GraphemeSource(TypedDict):
    role: str
    origin: Origin
class GraphemeProfile(TypedDict):
    component: GraphemeComponent
    table_sha256: str
    sources: tuple[GraphemeSource, ...]
def grapheme_profile() -> GraphemeProfile:
    rules = _VALUE_CONTEXT.profile["grapheme_rules"]
    if rules is None:
        raise ValueFailure("", (), "MissingGraphemeRules", None)
    return {"component": dict(rules["component"]), "table_sha256": rules["table_sha256"], "sources": tuple({"role": source["role"], "origin": {"source": dict(source["origin"]["source"]), "locator": list(source["origin"]["locator"])}} for source in rules["sources"])}
def format_defined(name: str) -> bool:
    return any(binding["name"] == name for binding in _VALUE_CONTEXT.profile["format_bindings"])
def recognize_format(name: str, text: str) -> bool | None:
    binding = next((binding for binding in _VALUE_CONTEXT.profile["format_bindings"] if binding["name"] == name), None)
    return None if binding is None else _format_accepts_fast(_VALUE_CONTEXT.profile["grapheme_rules"], binding["rule"], text)
def grapheme_count(text: str) -> int:
    rules = _VALUE_CONTEXT.profile["grapheme_rules"]
    if rules is None:
        raise ValueFailure("", (), "MissingGraphemeRules", None)
    return _grapheme_length(rules, text)
def validate_record_key(type_id: str, key: str) -> str:
    record = next((record for record in LIBRARY["records"] if record["type_id"] == type_id), None)
    if record is None:
        raise ValueFailure(type_id, (), "RecordType", key)
    rule = record["key_rule"]
    specialized = rule == "any" or rule in ("tid", "nsid") and recognize_format("key:" + rule, key) is True or rule.startswith("literal:") and key == rule[8:]
    if recognize_format("record-key", key) is not True or not specialized:
        raise ValueFailure(type_id, (), "InvalidRecordKey", key)
    return key
def lookup_type(target_id: str):
    return LEXICON_RUNTIME.lookup_type(target_id)
def lookup_definition(target_id: str):
    return lexicon.lookup_definition(target_id)
def validate_value(target_id: str, raw):
    return LEXICON_RUNTIME.validate_value(target_id, raw)
MATERIALIZATION_MANIFEST = lexicon.MATERIALIZATION_MANIFEST
MATERIALIZED_SCOPE_DIGEST = lexicon.MATERIALIZED_SCOPE_DIGEST
materialization_requirement = lexicon.materialization_requirement
initialize_with_requirement = lexicon.initialize_with_requirement
'''


def typescript_profile() -> str:
    return '''export const profileSignatures = lexiconRuntime.checked.signatures;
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
'''


def rust_profile() -> str:
    return '''pub fn initialize() -> Result<Context, AdapterLoadFailure> {
    initialize_from(LEXICON_GRAPH_GZ)
}
pub fn initialize_from(bytes: &[u8]) -> Result<Context, AdapterLoadFailure> {
    let generation = lexicon::initialize_from_bytes(bytes)
        .map_err(|err| AdapterLoadFailure::Generation(std::sync::Arc::new(err)))?;
    Ok(Context { generation })
}
#[derive(Debug, Clone)]
pub struct GraphemeComponent { pub unicode_version: String, pub uax29_revision: String, pub cluster_profile: String }
#[derive(Debug, Clone)]
pub struct GraphemeSource { pub role: String, pub origin: Origin }
#[derive(Debug, Clone)]
pub struct GraphemeProfile { pub component: GraphemeComponent, pub table_sha256: String, pub sources: Vec<GraphemeSource> }
pub fn grapheme_profile(context: &Context) -> Result<GraphemeProfile, AdapterRuntimeFailure> {
    let rules = context.graph().profile.grapheme_rules.as_ref().ok_or_else(|| AdapterRuntimeFailure::Contract("MissingGraphemeRules".to_owned()))?;
    Ok(GraphemeProfile {
        component: GraphemeComponent { unicode_version: rules.component.unicode_version.clone(), uax29_revision: rules.component.uax29_revision.clone(), cluster_profile: rules.component.cluster_profile.clone() },
        table_sha256: rules.table_sha256.clone(),
        sources: rules.sources.iter().map(|item| GraphemeSource { role: item.role.clone(), origin: Origin {
            source: SourceIdentity { repository: item.origin.source.repository.clone(), revision: item.origin.source.revision.clone(), path: item.origin.source.path.clone(), content_digest: item.origin.source.content_digest.clone() }, locator: item.origin.locator.clone(),
        }}).collect(),
    })
}
pub fn format_defined(context: &Context, name: &str) -> bool { context.graph().profile.format_bindings.iter().any(|binding| binding.name == name) }
pub fn recognize_format(context: &Context, name: &str, text: &str) -> Option<bool> {
    context.graph().profile.format_bindings.iter().find(|binding| binding.name == name).map(|binding| necoherence::semantic_validation::recognize_format(&binding.rule, context.graph().profile.grapheme_rules.as_ref(), text))
}
pub fn grapheme_count(context: &Context, text: &str) -> Result<usize, AdapterRuntimeFailure> {
    let rules = context.graph().profile.grapheme_rules.as_ref().ok_or_else(|| AdapterRuntimeFailure::Contract("MissingGraphemeRules".to_owned()))?;
    Ok(necoherence::semantic_validation::grapheme_count(rules, text))
}
pub fn validate_record_key<'a>(context: &Context, type_id: &str, key: &'a str) -> Result<&'a str, AdapterRuntimeFailure> {
    let library = library().map_err(AdapterRuntimeFailure::Load)?;
    let record = library.records.iter().find(|record| json_field(record, "type_id").and_then(json_str) == Some(type_id)).ok_or_else(|| AdapterRuntimeFailure::Contract(format!("RecordType: {type_id}")))?;
    let rule = json_field(record, "key_rule").and_then(json_str).ok_or_else(|| AdapterRuntimeFailure::Contract("record key rule".to_owned()))?;
    let specialized = match rule { "any" => true, "tid" | "nsid" => recognize_format(context, &format!("key:{rule}"), key) == Some(true), _ => rule.strip_prefix("literal:") == Some(key) };
    if recognize_format(context, "record-key", key) != Some(true) || !specialized { return Err(AdapterRuntimeFailure::Contract(format!("InvalidRecordKey: {type_id}: {key}"))); }
    Ok(key)
}
pub fn materialization_manifest() -> rt::MaterializationManifest { lexicon::materialization_manifest() }
pub fn materialization_requirement() -> rt::MaterializationRequirement { lexicon::materialization_requirement() }
pub fn lookup_definition(target_id: &str) -> rt::MaterializationLookup<rt::MaterializedDefinition> { lexicon::lookup_definition(target_id) }
pub fn lookup_type(context: &Context, target_id: &str) -> Result<rt::MaterializationLookup<rt::MaterializedType>, AdapterRuntimeFailure> {
    let wire_cx = context.wire_context()?;
    Ok(lexicon::lookup_type(&wire_cx, target_id))
}
pub fn validate_value(context: &Context, target_id: &str, value: &rt::JsonValue) -> Result<(), AdapterRuntimeFailure> {
    let wire_cx = context.wire_context()?;
    wire_cx.validate_value(target_id, value).map_err(AdapterRuntimeFailure::Runtime)
}
pub fn initialize_with_requirement(context: &Context, expected: &rt::MaterializationRequirement) -> Result<rt::CheckedMaterializationScope, rt::MaterializationAdmissionFailure> {
    lexicon::initialize_with_requirement(context.generation(), expected)
}
'''


def java_profile() -> str:
    return '''    public static String signatureExchangeJson() { return GRAPH_DOCUMENT_JSON; }
    public static WireValue signatureLibraryWire() { return SIGNATURE_LIBRARY; }
    private static final necoherence.semantic.SemanticValues.Context PROFILE_CONTEXT = LEXICON_RUNTIME.checked().valueContext();
    public static boolean format_defined(String name) { return PROFILE_CONTEXT.formatDefined(name); }
    public static java.util.Optional<Boolean> recognize_format(String name, String text) { return format_defined(name) ? java.util.Optional.of(PROFILE_CONTEXT.recognizeFormat(name,text)) : java.util.Optional.empty(); }
    public record GraphemeComponent(String unicode_version, String uax29_revision, String cluster_profile) {}
    public record GraphemeSource(String role, Origin origin) {}
    public record GraphemeProfile(GraphemeComponent component, String table_sha256, List<GraphemeSource> sources) {}
    public static GraphemeProfile grapheme_profile() {
        PROFILE_CONTEXT.graphemeRules();
        WireValue rules=field(field(SIGNATURE_LIBRARY,"profile"),"grapheme_rules");
        WireValue component=field(rules,"component");
        return new GraphemeProfile(new GraphemeComponent(string(component,"unicode_version"),string(component,"uax29_revision"),string(component,"cluster_profile")),string(rules,"table_sha256"),items(rules,"sources").stream().map(item->new GraphemeSource(string(item,"role"),Origin.from(field(item,"origin")))).toList());
    }
    public static int grapheme_count(String text) { return necoherence.semantic.SemanticGraphemes.graphemeLength(PROFILE_CONTEXT.graphemeRules(),text); }
    public static String validate_record_key(String typeId, String key) throws ValueRejection {
        WireValue record = lookup(items(LIBRARY,"records"),"type_id",typeId).orElseThrow(() -> new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),SimpleValueCondition.INVALID_DATA_MODEL,List.of(),new NullSlot<>()));
        String rule = string(record,"key_rule");
        boolean specialized = switch(rule) { case "any" -> true; case "tid", "nsid" -> PROFILE_CONTEXT.recognizeFormat("key:"+rule,key); default -> rule.startsWith("literal:") && key.equals(rule.substring(8)); };
        if (!PROFILE_CONTEXT.recognizeFormat("record-key",key) || !specialized) throw new ValueRejection(TypeSignatures.typeReference(typeId),List.of(),new KeyFormat("record-key"),List.of(),new Present<>(new necoherence.semantic.ExactJson.JsonStr(key)));
        return key;
    }
    public static TypeSignatures.MaterializationManifest materializationManifest() { return Lexicon.materializationManifest(); }
    public static TypeSignatures.MaterializationRequirement materializationRequirement() { return Lexicon.materializationRequirement(); }
    public static TypeSignatures.MaterializationLookup<TypeSignatures.MaterializedDefinition> lookupDefinition(String targetId) { return Lexicon.lookupDefinition(targetId); }
    public static TypeSignatures.MaterializationLookup<Lexicon.Codec<?>> lookupType(String targetId) { return LEXICON_RUNTIME.lookupType(targetId); }
    public static void validateValue(String targetId, WireValue value) throws ValueRejection { LEXICON_RUNTIME.validateValue(targetId, value); }
    public static TypeSignatures.CheckedMaterializationScope initializeWithRequirement(TypeSignatures.MaterializationRequirement expected) throws TypeSignatures.MaterializationRequirementMismatch {
        return Lexicon.initializeWithRequirement(LEXICON_RUNTIME.checked(), expected);
    }
'''


GLEAM_PROFILE = '''
pub type GraphemeComponent { GraphemeComponent(unicode_version: String, uax29_revision: String, cluster_profile: String) }
pub type GraphemeSource { GraphemeSource(role: String, origin: Origin) }
pub type GraphemeProfile { GraphemeProfile(component: GraphemeComponent, table_sha256: String, sources: List(GraphemeSource)) }
pub fn grapheme_profile(context: lexicon.Context) -> Result(GraphemeProfile, signatures.Failure) {
  use wire <- result.try(signatures.encode_library(signatures.checked_library(lexicon.checked_generation(context))))
  use library <- result.try(result.map_error(values.parse_wire(wire), signatures.Json))
  use profile <- result.try(field(library, "profile"))
  use rules <- result.try(field(profile, "grapheme_rules"))
  use component <- result.try(field(rules, "component"))
  use unicode_version <- result.try(text(component, "unicode_version"))
  use uax29_revision <- result.try(text(component, "uax29_revision"))
  use cluster_profile <- result.try(text(component, "cluster_profile"))
  use digest <- result.try(text(rules, "table_sha256"))
  use sources <- result.try(items(rules, "sources"))
  use sources <- result.try(list.try_map(sources, fn(item) {
    use role <- result.try(text(item, "role"))
    use origin <- result.try(field(item, "origin"))
    use source <- result.try(field(origin, "source"))
    use repository <- result.try(text(source, "repository"))
    use revision <- result.try(text(source, "revision"))
    use path <- result.try(text(source, "path"))
    use digest <- result.try(text(source, "content_digest"))
    use locator <- result.try(items(origin, "locator"))
    use locator <- result.try(list.try_map(locator, fn(item) { case item { json.JsonValueStr(value) -> Ok(value) _ -> Error(signatures.syntax("origin locator")) } }))
    Ok(GraphemeSource(role, Origin(SourceIdentity(repository, revision, path, digest), locator)))
  }))
  Ok(GraphemeProfile(GraphemeComponent(unicode_version, uax29_revision, cluster_profile), digest, sources))
}
pub fn format_defined(context: lexicon.Context, name: String) -> Bool {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  list.any(graph.profile.format_bindings, fn(binding) { binding.name == name })
}
pub fn recognize_format(context: lexicon.Context, name: String, text: String) -> Option(Bool) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case list.find(graph.profile.format_bindings, fn(binding) { binding.name == name }) { Ok(binding) -> Some(validation.recognizes(graph.profile.grapheme_rules, binding.rule, text)) Error(_) -> None }
}
pub fn grapheme_count(context: lexicon.Context, text: String) -> Result(Int, signatures.Failure) {
  let graph = signatures.checked_graph(lexicon.checked_generation(context))
  case graph.profile.grapheme_rules { Some(rules) -> Ok(validation.grapheme_count(rules, text)) None -> Error(signatures.syntax("MissingGraphemeRules")) }
}
pub fn validate_record_key(context: lexicon.Context, type_id: String, key: String) -> Result(String, signatures.Failure) {
  use library <- result.try(initialize())
  use records <- result.try(items(library.value, "records"))
  case list.find(records, fn(item) { text(item, "type_id") == Ok(type_id) }) {
    Error(_) -> Error(signatures.syntax("RecordType: " <> type_id))
    Ok(record) -> {
      use rule <- result.try(text(record, "key_rule"))
      let specialized = case rule { "any" -> True "tid" | "nsid" -> recognize_format(context, "key:" <> rule, key) == Some(True) _ -> string.starts_with(rule, "literal:") && string.drop_start(rule, 8) == key }
      case recognize_format(context, "record-key", key) == Some(True) && specialized { True -> Ok(key) False -> Error(signatures.syntax("InvalidRecordKey: " <> type_id)) }
    }
  }
}
pub fn materialization_manifest() -> signatures.MaterializationManifest { lexicon.materialization_manifest() }
pub fn materialization_requirement() -> signatures.MaterializationRequirement { lexicon.materialization_requirement() }
pub fn lookup_definition(target_id: String) -> signatures.MaterializationLookup(signatures.MaterializedDefinition) { lexicon.lookup_definition(target_id) }
pub fn lookup_type(context: lexicon.Context, target_id: String) -> signatures.MaterializationLookup(signatures.MaterializedType) { lexicon.lookup_type(context, target_id) }
pub fn validate_value(context: lexicon.Context, target_id: String, raw: json.JsonValue) -> Result(Nil, lexicon.ValueFailure) { lexicon.validate_value(context, target_id, raw) }
pub fn initialize_with_requirement(checked: signatures.CheckedGeneration, expected: signatures.MaterializationRequirement) -> Result(lexicon.Context, signatures.MaterializationRequirementMismatch) { lexicon.initialize_with_requirement(checked, expected) }
'''


def gleam_generation() -> str:
    return '''
@external(erlang, "adapter_ffi", "lexicon_graph_gz")
fn ffi_lexicon_graph_gz() -> Result(BitArray, String)
pub fn admitted_generation() -> Result(signatures.CheckedGeneration, signatures.CompressedGraphFailure) {
  case ffi_lexicon_graph_gz() {
    Error(reason) -> Error(signatures.Decompression(reason))
    Ok(compressed) -> result.map(lexicon.initialize_from_bytes(compressed), lexicon.checked_generation)
  }
}
'''
