use crate::lexicon;
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::Value;
use std::any::Any;
use std::io::Read;
use necoherence::semantic_codegen_runtime as rt;
pub use necoherence::semantic_codegen_runtime::RuntimeFailure;
pub const LEXICON_GRAPH_GZ: &[u8] = include_bytes!("lexicon.graph.json.gz");
pub const ADAPTER_LIBRARY_GZ: &[u8] = include_bytes!("adapter_library.json.gz");
fn gunzip_static(bytes: &'static [u8]) -> &'static str {
    let mut decoder = GzDecoder::new(bytes);
    let mut text = String::new();
    decoder.read_to_string(&mut text).expect("embedded gzip JSON");
    Box::leak(text.into_boxed_str())
}
pub fn adapter_json() -> &'static str {
    static TEXT: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| gunzip_static(ADAPTER_LIBRARY_GZ))
}
fn graph_document_json() -> &'static str {
    static TEXT: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    TEXT.get_or_init(|| gunzip_static(LEXICON_GRAPH_GZ))
}
pub struct Context { generation: necoherence::signature_admission::CheckedSignatureGeneration }
impl Context {
    pub fn graph(&self) -> &necoherence::semantic_types::SemanticGraph { self.generation.graph() }
    pub fn generation(&self) -> &necoherence::signature_admission::CheckedSignatureGeneration { &self.generation }
    pub fn into_generation(self) -> necoherence::signature_admission::CheckedSignatureGeneration { self.generation }
    pub fn wire_context(&self) -> Result<lexicon::Context<'_>, RuntimeFailure> {
        lexicon::initialize(&self.generation).map_err(|cause| rt::representation(format!("lexicon basis mismatch: {cause:?}")))
    }
    fn reference(&self, type_id: &str) -> Result<&necoherence::semantic_types::TypeRef, RuntimeFailure> {
        self.graph().nodes.iter().find(|node| node.reference.definition_name.as_ref() == type_id).map(|node| &node.reference).ok_or_else(|| rt::representation(format!("UnknownType: {type_id}")))
    }
}
fn decode_native<T: lexicon::WireValue>(context: &Context, type_id: &str, wire: &str) -> Result<T, RuntimeFailure> {
    let cx = context.wire_context()?;
    lexicon::decode(&cx, context.reference(type_id)?, wire)
}
fn decode_defaulted<T: lexicon::WireValue>(context: &Context, type_id: &str, wire: &str) -> Result<(T, Vec<necoherence::semantic_validation::DefaultApplication>), RuntimeFailure> {
    let cx = context.wire_context()?;
    let decoded = lexicon::decode_with_defaults::<T>(&cx, context.reference(type_id)?, wire)?;
    let applications = decoded.applications().to_vec();
    Ok((decoded.into_value(), applications))
}
pub fn encode_native<T: lexicon::WireValue>(context: &Context, type_id: &str, value: &T) -> Result<String, RuntimeFailure> {
    let cx = context.wire_context()?;
    let wire = value.write_wire(&cx)?;
    encode_validated_json(context, type_id, &wire)
}
fn encode_validated_json(context: &Context, type_id: &str, wire: &rt::JsonValue) -> Result<String, RuntimeFailure> {
    let mut validator = necoherence::semantic_validation::PreparedValidator::new(context.graph(), necoherence::semantic_validation::FormatWorkspace::empty());
    match validator.accepts_value(context.reference(type_id)?, wire) {
        necoherence::semantic_types::ValueDecision::Accepted => rt::encode_json(wire),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub fn library() -> Result<AdapterLibrary, serde_json::Error> { serde_json::from_str(adapter_json()) }
#[derive(Debug, Clone, Deserialize)]
pub struct SignatureMetadata { pub groups: Vec<Value>, pub annotations: Vec<Value>, pub definitions: Vec<Value> }
pub fn signature_metadata() -> Result<SignatureMetadata, serde_json::Error> { serde_json::from_str(graph_index().metadata_json) }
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
pub struct DecodedValue {
    type_id: &'static str,
    value: Box<dyn Any + Send + Sync>,
    encode: fn(&Context, &'static str, &(dyn Any + Send + Sync)) -> Result<String, RuntimeFailure>,
    applications: Vec<necoherence::semantic_validation::DefaultApplication>,
}
impl std::fmt::Debug for DecodedValue { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("DecodedValue").field("type_id", &self.type_id).finish() } }
impl DecodedValue {
    pub fn type_id(&self) -> &'static str { self.type_id }
    pub fn applications(&self) -> &[necoherence::semantic_validation::DefaultApplication] { &self.applications }
    fn encode(self, context: &Context) -> Result<String, RuntimeFailure> { (self.encode)(context, self.type_id, self.value.as_ref()) }
}
pub fn extract<T: lexicon::WireValue + 'static>(decoded: DecodedValue) -> Result<T, RuntimeFailure> {
    decoded.value.downcast::<T>().map(|boxed| *boxed).map_err(|_| rt::representation("native TypeId mismatch"))
}
fn encode_typed<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, value: &(dyn Any + Send + Sync)) -> Result<String, RuntimeFailure> {
    let typed = value.downcast_ref::<T>().ok_or_else(|| rt::representation("native TypeId mismatch"))?;
    encode_native(context, type_id, typed)
}
fn decode_typed<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, RuntimeFailure> {
    let value = decode_native::<T>(context, type_id, wire)?;
    Ok(DecodedValue { type_id, value: Box::new(value), encode: encode_typed::<T>, applications: Vec::new() })
}
fn decode_typed_defaults<T: lexicon::WireValue + Send + Sync + 'static>(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, RuntimeFailure> {
    let (value, applications) = decode_defaulted::<T>(context, type_id, wire)?;
    Ok(DecodedValue { type_id, value: Box::new(value), encode: encode_typed::<T>, applications })
}
fn encode_graph_json(context: &Context, type_id: &'static str, value: &(dyn Any + Send + Sync)) -> Result<String, RuntimeFailure> {
    let json = value.downcast_ref::<rt::JsonValue>().ok_or_else(|| rt::representation("graph JsonValue mismatch"))?;
    encode_validated_json(context, type_id, json)
}
fn decode_graph_json(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, RuntimeFailure> {
    let value = necoherence::exact_json::parse_json_text(wire).map_err(|err| RuntimeFailure::Json(format!("{err:?}")))?;
    let _ = encode_validated_json(context, type_id, &value)?;
    Ok(DecodedValue { type_id, value: Box::new(value), encode: encode_graph_json, applications: Vec::new() })
}
fn decode_graph_json_defaults(context: &Context, type_id: &'static str, wire: &str) -> Result<DecodedValue, RuntimeFailure> {
    let reference = context.reference(type_id)?;
    let validator = necoherence::semantic_validation::PreparedValidator::new(context.graph(), necoherence::semantic_validation::FormatWorkspace::empty());
    let defaulted = necoherence::semantic_validation::decode_with_defaults(&validator, reference, wire).map_err(RuntimeFailure::Defaults)?;
    let applications = defaulted.applications().to_vec();
    Ok(DecodedValue { type_id, value: Box::new(defaulted.value().clone()), encode: encode_graph_json, applications })
}
pub struct Codec {
    pub type_id: &'static str,
    descriptor: TypeDescriptor,
    decode: fn(&Context, &'static str, &str) -> Result<DecodedValue, RuntimeFailure>,
    decode_with_defaults: fn(&Context, &'static str, &str) -> Result<DecodedValue, RuntimeFailure>,
}
impl Codec {
    pub fn descriptor(&self) -> TypeDescriptor { self.descriptor }
    pub fn field_names(&self) -> &'static [&'static str] { self.descriptor.field_names }
    pub fn decode(&self, context: &Context, wire: &str) -> Result<DecodedValue, RuntimeFailure> { (self.decode)(context, self.type_id, wire) }
    pub fn decode_with_defaults(&self, context: &Context, wire: &str) -> Result<DecodedValue, RuntimeFailure> { (self.decode_with_defaults)(context, self.type_id, wire) }
    pub fn encode(&self, context: &Context, value: DecodedValue) -> Result<String, RuntimeFailure> {
        if value.type_id != self.type_id { return Err(rt::representation("codec TypeId mismatch")); }
        value.encode(context)
    }
}
pub enum CodecLookup { Codec(Codec), NonCodec(&'static str), UnknownType }
pub fn codec(type_id: &str) -> CodecLookup {
    let index = graph_index();
    if let Some(&reason) = index.non_codecs.get(type_id) {
        return CodecLookup::NonCodec(reason);
    }
    let Some(&descriptor) = index.descriptors.get(type_id) else {
        return CodecLookup::UnknownType;
    };
    let (decode, decode_with_defaults): (
        fn(&Context, &'static str, &str) -> Result<DecodedValue, RuntimeFailure>,
        fn(&Context, &'static str, &str) -> Result<DecodedValue, RuntimeFailure>,
    ) = match descriptor.type_id {
        "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref" => (decode_typed::<lexicon::app_bsky_actor_defs_adultContentPref__defs_adultContentPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_adultContentPref__defs_adultContentPref>),
        "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide" => (decode_typed::<lexicon::app_bsky_actor_defs_bskyAppProgressGuide__defs_bskyAppProgressGuide>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_bskyAppProgressGuide__defs_bskyAppProgressGuide>),
        "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref" => (decode_typed::<lexicon::app_bsky_actor_defs_bskyAppStatePref__defs_bskyAppStatePref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_bskyAppStatePref__defs_bskyAppStatePref>),
        "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref" => (decode_typed::<lexicon::app_bsky_actor_defs_contentLabelPref__defs_contentLabelPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_contentLabelPref__defs_contentLabelPref>),
        "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref" => (decode_typed::<lexicon::app_bsky_actor_defs_declaredAgePref__defs_declaredAgePref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_declaredAgePref__defs_declaredAgePref>),
        "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref" => (decode_typed::<lexicon::app_bsky_actor_defs_feedViewPref__defs_feedViewPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_feedViewPref__defs_feedViewPref>),
        "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_hiddenPostsPref__defs_hiddenPostsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_hiddenPostsPref__defs_hiddenPostsPref>),
        "app.bsky.actor.defs#interestsPref@/defs/interestsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_interestsPref__defs_interestsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_interestsPref__defs_interestsPref>),
        "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers" => (decode_typed::<lexicon::app_bsky_actor_defs_knownFollowers__defs_knownFollowers>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_knownFollowers__defs_knownFollowers>),
        "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem" => (decode_typed::<lexicon::app_bsky_actor_defs_labelerPrefItem__defs_labelerPrefItem>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_labelerPrefItem__defs_labelerPrefItem>),
        "app.bsky.actor.defs#labelersPref@/defs/labelersPref" => (decode_typed::<lexicon::app_bsky_actor_defs_labelersPref__defs_labelersPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_labelersPref__defs_labelersPref>),
        "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences" => (decode_typed::<lexicon::app_bsky_actor_defs_liveEventPreferences__defs_liveEventPreferences>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_liveEventPreferences__defs_liveEventPreferences>),
        "app.bsky.actor.defs#mutedWord@/defs/mutedWord" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWord__defs_mutedWord>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWord__defs_mutedWord>),
        "app.bsky.actor.defs#mutedWordTarget@/defs/mutedWordTarget" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWordTarget__defs_mutedWordTarget>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWordTarget__defs_mutedWordTarget>),
        "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWordsPref__defs_mutedWordsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWordsPref__defs_mutedWordsPref>),
        "app.bsky.actor.defs#nux@/defs/nux" => (decode_typed::<lexicon::app_bsky_actor_defs_nux__defs_nux>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_nux__defs_nux>),
        "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_personalDetailsPref__defs_personalDetailsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_personalDetailsPref__defs_personalDetailsPref>),
        "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_postInteractionSettingsPref__defs_postInteractionSettingsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_postInteractionSettingsPref__defs_postInteractionSettingsPref>),
        "app.bsky.actor.defs#preferences@/defs/preferences" => (decode_typed::<lexicon::app_bsky_actor_defs_preferences__defs_preferences>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_preferences__defs_preferences>),
        "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociated__defs_profileAssociated>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociated__defs_profileAssociated>),
        "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedActivitySubscription__defs_profileAssociatedActivitySubscription>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedActivitySubscription__defs_profileAssociatedActivitySubscription>),
        "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedChat__defs_profileAssociatedChat>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedChat__defs_profileAssociatedChat>),
        "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedGerm__defs_profileAssociatedGerm>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedGerm__defs_profileAssociatedGerm>),
        "app.bsky.actor.defs#profileView@/defs/profileView" => (decode_typed::<lexicon::app_bsky_actor_defs_profileView__defs_profileView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileView__defs_profileView>),
        "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic" => (decode_typed::<lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic>),
        "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed" => (decode_typed::<lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed>),
        "app.bsky.actor.defs#savedFeed@/defs/savedFeed" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeed__defs_savedFeed>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeed__defs_savedFeed>),
        "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeedsPref__defs_savedFeedsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeedsPref__defs_savedFeedsPref>),
        "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeedsPrefV2__defs_savedFeedsPrefV2>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeedsPrefV2__defs_savedFeedsPrefV2>),
        "app.bsky.actor.defs#statusView@/defs/statusView" => (decode_typed::<lexicon::app_bsky_actor_defs_statusView__defs_statusView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_statusView__defs_statusView>),
        "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref" => (decode_typed::<lexicon::app_bsky_actor_defs_threadViewPref__defs_threadViewPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_threadViewPref__defs_threadViewPref>),
        "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationPrefs__defs_verificationPrefs>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationPrefs__defs_verificationPrefs>),
        "app.bsky.actor.defs#verificationState@/defs/verificationState" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationState__defs_verificationState>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationState__defs_verificationState>),
        "app.bsky.actor.defs#verificationView@/defs/verificationView" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationView__defs_verificationView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationView__defs_verificationView>),
        "app.bsky.actor.defs#viewerState@/defs/viewerState" => (decode_typed::<lexicon::app_bsky_actor_defs_viewerState__defs_viewerState>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_viewerState__defs_viewerState>),
        "app.bsky.actor.getPreferences@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_input>),
        "app.bsky.actor.getPreferences@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>),
        "app.bsky.actor.getPreferences@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_parameters>),
        "app.bsky.actor.getProfile@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_input>),
        "app.bsky.actor.getProfile@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>),
        "app.bsky.actor.getProfile@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_parameters>),
        "app.bsky.actor.getProfiles@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_input>),
        "app.bsky.actor.getProfiles@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>),
        "app.bsky.actor.getProfiles@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_parameters>),
        "app.bsky.actor.getSuggestions@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_input>),
        "app.bsky.actor.getSuggestions@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>),
        "app.bsky.actor.getSuggestions@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_parameters>),
        "app.bsky.actor.putPreferences@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_input_schema>),
        "app.bsky.actor.putPreferences@/defs/main/output" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_output>),
        "app.bsky.actor.putPreferences@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_parameters>),
        "app.bsky.actor.searchActors@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_input>),
        "app.bsky.actor.searchActors@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>),
        "app.bsky.actor.searchActors@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_parameters>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_input>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters>),
        "app.bsky.bookmark.createBookmark@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema>),
        "app.bsky.bookmark.createBookmark@/defs/main/output" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_output>),
        "app.bsky.bookmark.createBookmark@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_parameters>),
        "app.bsky.bookmark.defs#bookmark@/defs/bookmark" => (decode_typed::<lexicon::app_bsky_bookmark_defs_bookmark__defs_bookmark>, decode_typed_defaults::<lexicon::app_bsky_bookmark_defs_bookmark__defs_bookmark>),
        "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView" => (decode_typed::<lexicon::app_bsky_bookmark_defs_bookmarkView__defs_bookmarkView>, decode_typed_defaults::<lexicon::app_bsky_bookmark_defs_bookmarkView__defs_bookmarkView>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/output" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_output>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_parameters>),
        "app.bsky.bookmark.getBookmarks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_input>),
        "app.bsky.bookmark.getBookmarks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>),
        "app.bsky.bookmark.getBookmarks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters>),
        "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio" => (decode_typed::<lexicon::app_bsky_embed_defs_aspectRatio__defs_aspectRatio>, decode_typed_defaults::<lexicon::app_bsky_embed_defs_aspectRatio__defs_aspectRatio>),
        "app.bsky.embed.external#colorRGB@/defs/colorRGB" => (decode_typed::<lexicon::app_bsky_embed_external_colorRGB__defs_colorRGB>, decode_typed_defaults::<lexicon::app_bsky_embed_external_colorRGB__defs_colorRGB>),
        "app.bsky.embed.external#external@/defs/external" => (decode_typed::<lexicon::app_bsky_embed_external_external__defs_external>, decode_typed_defaults::<lexicon::app_bsky_embed_external_external__defs_external>),
        "app.bsky.embed.external#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_external_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_external_view__defs_view>),
        "app.bsky.embed.external#viewExternal@/defs/viewExternal" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternal__defs_viewExternal>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternal__defs_viewExternal>),
        "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternalSource__defs_viewExternalSource>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternalSource__defs_viewExternalSource>),
        "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternalSourceTheme__defs_viewExternalSourceTheme>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternalSourceTheme__defs_viewExternalSourceTheme>),
        "app.bsky.embed.external@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_external__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_external__defs_main>),
        "app.bsky.embed.gallery#image@/defs/image" => (decode_typed::<lexicon::app_bsky_embed_gallery_image__defs_image>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_image__defs_image>),
        "app.bsky.embed.gallery#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_gallery_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_view__defs_view>),
        "app.bsky.embed.gallery#viewImage@/defs/viewImage" => (decode_typed::<lexicon::app_bsky_embed_gallery_viewImage__defs_viewImage>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_viewImage__defs_viewImage>),
        "app.bsky.embed.gallery@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_gallery__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery__defs_main>),
        "app.bsky.embed.images#image@/defs/image" => (decode_typed::<lexicon::app_bsky_embed_images_image__defs_image>, decode_typed_defaults::<lexicon::app_bsky_embed_images_image__defs_image>),
        "app.bsky.embed.images#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_images_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_images_view__defs_view>),
        "app.bsky.embed.images#viewImage@/defs/viewImage" => (decode_typed::<lexicon::app_bsky_embed_images_viewImage__defs_viewImage>, decode_typed_defaults::<lexicon::app_bsky_embed_images_viewImage__defs_viewImage>),
        "app.bsky.embed.images@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_images__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_images__defs_main>),
        "app.bsky.embed.record#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_record_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_record_view__defs_view>),
        "app.bsky.embed.record#viewBlocked@/defs/viewBlocked" => (decode_typed::<lexicon::app_bsky_embed_record_viewBlocked__defs_viewBlocked>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewBlocked__defs_viewBlocked>),
        "app.bsky.embed.record#viewDetached@/defs/viewDetached" => (decode_typed::<lexicon::app_bsky_embed_record_viewDetached__defs_viewDetached>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewDetached__defs_viewDetached>),
        "app.bsky.embed.record#viewNotFound@/defs/viewNotFound" => (decode_typed::<lexicon::app_bsky_embed_record_viewNotFound__defs_viewNotFound>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewNotFound__defs_viewNotFound>),
        "app.bsky.embed.record#viewRecord@/defs/viewRecord" => (decode_typed::<lexicon::app_bsky_embed_record_viewRecord__defs_viewRecord>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewRecord__defs_viewRecord>),
        "app.bsky.embed.record@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_record__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_record__defs_main>),
        "app.bsky.embed.recordWithMedia#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_recordWithMedia_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_recordWithMedia_view__defs_view>),
        "app.bsky.embed.recordWithMedia@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_recordWithMedia__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_recordWithMedia__defs_main>),
        "app.bsky.embed.video#caption@/defs/caption" => (decode_typed::<lexicon::app_bsky_embed_video_caption__defs_caption>, decode_typed_defaults::<lexicon::app_bsky_embed_video_caption__defs_caption>),
        "app.bsky.embed.video#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_video_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_video_view__defs_view>),
        "app.bsky.embed.video@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_video__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_video__defs_main>),
        "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor" => (decode_typed::<lexicon::app_bsky_feed_defs_blockedAuthor__defs_blockedAuthor>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_blockedAuthor__defs_blockedAuthor>),
        "app.bsky.feed.defs#blockedPost@/defs/blockedPost" => (decode_typed::<lexicon::app_bsky_feed_defs_blockedPost__defs_blockedPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_blockedPost__defs_blockedPost>),
        "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost" => (decode_typed::<lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost>),
        "app.bsky.feed.defs#generatorView@/defs/generatorView" => (decode_typed::<lexicon::app_bsky_feed_defs_generatorView__defs_generatorView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_generatorView__defs_generatorView>),
        "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState" => (decode_typed::<lexicon::app_bsky_feed_defs_generatorViewerState__defs_generatorViewerState>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_generatorViewerState__defs_generatorViewerState>),
        "app.bsky.feed.defs#interaction@/defs/interaction" => (decode_typed::<lexicon::app_bsky_feed_defs_interaction__defs_interaction>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_interaction__defs_interaction>),
        "app.bsky.feed.defs#knownLikers@/defs/knownLikers" => (decode_typed::<lexicon::app_bsky_feed_defs_knownLikers__defs_knownLikers>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_knownLikers__defs_knownLikers>),
        "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost" => (decode_typed::<lexicon::app_bsky_feed_defs_notFoundPost__defs_notFoundPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_notFoundPost__defs_notFoundPost>),
        "app.bsky.feed.defs#postView@/defs/postView" => (decode_typed::<lexicon::app_bsky_feed_defs_postView__defs_postView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_postView__defs_postView>),
        "app.bsky.feed.defs#reasonPin@/defs/reasonPin" => (decode_typed::<lexicon::app_bsky_feed_defs_reasonPin__defs_reasonPin>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_reasonPin__defs_reasonPin>),
        "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost" => (decode_typed::<lexicon::app_bsky_feed_defs_reasonRepost__defs_reasonRepost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_reasonRepost__defs_reasonRepost>),
        "app.bsky.feed.defs#replyRef@/defs/replyRef" => (decode_typed::<lexicon::app_bsky_feed_defs_replyRef__defs_replyRef>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_replyRef__defs_replyRef>),
        "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonFeedPost__defs_skeletonFeedPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonFeedPost__defs_skeletonFeedPost>),
        "app.bsky.feed.defs#skeletonReasonPin@/defs/skeletonReasonPin" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonReasonPin__defs_skeletonReasonPin>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonReasonPin__defs_skeletonReasonPin>),
        "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonReasonRepost__defs_skeletonReasonRepost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonReasonRepost__defs_skeletonReasonRepost>),
        "app.bsky.feed.defs#threadContext@/defs/threadContext" => (decode_typed::<lexicon::app_bsky_feed_defs_threadContext__defs_threadContext>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadContext__defs_threadContext>),
        "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost" => (decode_typed::<lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost>),
        "app.bsky.feed.defs#threadgateView@/defs/threadgateView" => (decode_typed::<lexicon::app_bsky_feed_defs_threadgateView__defs_threadgateView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadgateView__defs_threadgateView>),
        "app.bsky.feed.defs#viewerState@/defs/viewerState" => (decode_typed::<lexicon::app_bsky_feed_defs_viewerState__defs_viewerState>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_viewerState__defs_viewerState>),
        "app.bsky.feed.getAuthorFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_input>),
        "app.bsky.feed.getAuthorFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>),
        "app.bsky.feed.getAuthorFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters>),
        "app.bsky.feed.getFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_input>),
        "app.bsky.feed.getFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>),
        "app.bsky.feed.getFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_parameters>),
        "app.bsky.feed.getFeedGenerator@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_input>),
        "app.bsky.feed.getFeedGenerator@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>),
        "app.bsky.feed.getFeedGenerator@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters>),
        "app.bsky.feed.getFeedGenerators@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_input>),
        "app.bsky.feed.getFeedGenerators@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>),
        "app.bsky.feed.getFeedGenerators@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters>),
        "app.bsky.feed.getLikes#like@/defs/like" => (decode_typed::<lexicon::app_bsky_feed_getLikes_like__defs_like>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes_like__defs_like>),
        "app.bsky.feed.getLikes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_input>),
        "app.bsky.feed.getLikes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>),
        "app.bsky.feed.getLikes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_parameters>),
        "app.bsky.feed.getListFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_input>),
        "app.bsky.feed.getListFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>),
        "app.bsky.feed.getListFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_parameters>),
        "app.bsky.feed.getPostThread@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_input>),
        "app.bsky.feed.getPostThread@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>),
        "app.bsky.feed.getPostThread@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_parameters>),
        "app.bsky.feed.getPosts@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_input>),
        "app.bsky.feed.getPosts@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>),
        "app.bsky.feed.getPosts@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_parameters>),
        "app.bsky.feed.getQuotes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_input>),
        "app.bsky.feed.getQuotes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>),
        "app.bsky.feed.getQuotes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_parameters>),
        "app.bsky.feed.getRepostedBy@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_input>),
        "app.bsky.feed.getRepostedBy@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>),
        "app.bsky.feed.getRepostedBy@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_input>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters>),
        "app.bsky.feed.getTimeline@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_input>),
        "app.bsky.feed.getTimeline@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>),
        "app.bsky.feed.getTimeline@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_parameters>),
        "app.bsky.feed.post#entity@/defs/entity" => (decode_typed::<lexicon::app_bsky_feed_post_entity__defs_entity>, decode_typed_defaults::<lexicon::app_bsky_feed_post_entity__defs_entity>),
        "app.bsky.feed.post#replyRef@/defs/replyRef" => (decode_typed::<lexicon::app_bsky_feed_post_replyRef__defs_replyRef>, decode_typed_defaults::<lexicon::app_bsky_feed_post_replyRef__defs_replyRef>),
        "app.bsky.feed.post#textSlice@/defs/textSlice" => (decode_typed::<lexicon::app_bsky_feed_post_textSlice__defs_textSlice>, decode_typed_defaults::<lexicon::app_bsky_feed_post_textSlice__defs_textSlice>),
        "app.bsky.feed.post@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_post__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_post__defs_main>),
        "app.bsky.feed.postgate#disableRule@/defs/disableRule" => (decode_typed::<lexicon::app_bsky_feed_postgate_disableRule__defs_disableRule>, decode_typed_defaults::<lexicon::app_bsky_feed_postgate_disableRule__defs_disableRule>),
        "app.bsky.feed.postgate@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_postgate__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_postgate__defs_main>),
        "app.bsky.feed.searchPosts@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_input>),
        "app.bsky.feed.searchPosts@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>),
        "app.bsky.feed.searchPosts@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_parameters>),
        "app.bsky.feed.sendInteractions@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema>),
        "app.bsky.feed.sendInteractions@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>),
        "app.bsky.feed.sendInteractions@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_parameters>),
        "app.bsky.feed.threadgate#followerRule@/defs/followerRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_followerRule__defs_followerRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_followerRule__defs_followerRule>),
        "app.bsky.feed.threadgate#followingRule@/defs/followingRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_followingRule__defs_followingRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_followingRule__defs_followingRule>),
        "app.bsky.feed.threadgate#listRule@/defs/listRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_listRule__defs_listRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_listRule__defs_listRule>),
        "app.bsky.feed.threadgate#mentionRule@/defs/mentionRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_mentionRule__defs_mentionRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_mentionRule__defs_mentionRule>),
        "app.bsky.feed.threadgate@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_threadgate__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate__defs_main>),
        "app.bsky.graph.block@/defs/main" => (decode_typed::<lexicon::app_bsky_graph_block__defs_main>, decode_typed_defaults::<lexicon::app_bsky_graph_block__defs_main>),
        "app.bsky.graph.defs#listItemView@/defs/listItemView" => (decode_typed::<lexicon::app_bsky_graph_defs_listItemView__defs_listItemView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listItemView__defs_listItemView>),
        "app.bsky.graph.defs#listPurpose@/defs/listPurpose" => (decode_typed::<lexicon::app_bsky_graph_defs_listPurpose__defs_listPurpose>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listPurpose__defs_listPurpose>),
        "app.bsky.graph.defs#listView@/defs/listView" => (decode_typed::<lexicon::app_bsky_graph_defs_listView__defs_listView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listView__defs_listView>),
        "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic" => (decode_typed::<lexicon::app_bsky_graph_defs_listViewBasic__defs_listViewBasic>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listViewBasic__defs_listViewBasic>),
        "app.bsky.graph.defs#listViewerState@/defs/listViewerState" => (decode_typed::<lexicon::app_bsky_graph_defs_listViewerState__defs_listViewerState>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listViewerState__defs_listViewerState>),
        "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor" => (decode_typed::<lexicon::app_bsky_graph_defs_notFoundActor__defs_notFoundActor>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_notFoundActor__defs_notFoundActor>),
        "app.bsky.graph.defs#relationship@/defs/relationship" => (decode_typed::<lexicon::app_bsky_graph_defs_relationship__defs_relationship>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_relationship__defs_relationship>),
        "app.bsky.graph.defs#starterPackView@/defs/starterPackView" => (decode_typed::<lexicon::app_bsky_graph_defs_starterPackView__defs_starterPackView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_starterPackView__defs_starterPackView>),
        "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic" => (decode_typed::<lexicon::app_bsky_graph_defs_starterPackViewBasic__defs_starterPackViewBasic>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_starterPackViewBasic__defs_starterPackViewBasic>),
        "app.bsky.graph.follow@/defs/main" => (decode_typed::<lexicon::app_bsky_graph_follow__defs_main>, decode_typed_defaults::<lexicon::app_bsky_graph_follow__defs_main>),
        "app.bsky.graph.getBlocks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_input>),
        "app.bsky.graph.getBlocks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>),
        "app.bsky.graph.getBlocks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_parameters>),
        "app.bsky.graph.getFollowers@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_input>),
        "app.bsky.graph.getFollowers@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>),
        "app.bsky.graph.getFollowers@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_parameters>),
        "app.bsky.graph.getFollows@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_input>),
        "app.bsky.graph.getFollows@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>),
        "app.bsky.graph.getFollows@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_parameters>),
        "app.bsky.graph.getKnownFollowers@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_input>),
        "app.bsky.graph.getKnownFollowers@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>),
        "app.bsky.graph.getKnownFollowers@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters>),
        "app.bsky.graph.getList@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_input>),
        "app.bsky.graph.getList@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_output_schema>),
        "app.bsky.graph.getList@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_parameters>),
        "app.bsky.graph.getLists@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_input>),
        "app.bsky.graph.getLists@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_output_schema>),
        "app.bsky.graph.getLists@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_parameters>),
        "app.bsky.graph.getMutes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_input>),
        "app.bsky.graph.getMutes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>),
        "app.bsky.graph.getMutes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_parameters>),
        "app.bsky.graph.getRelationships@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_input>),
        "app.bsky.graph.getRelationships@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>),
        "app.bsky.graph.getRelationships@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_parameters>),
        "app.bsky.graph.getStarterPack@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_input>),
        "app.bsky.graph.getStarterPack@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>),
        "app.bsky.graph.getStarterPack@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_parameters>),
        "app.bsky.graph.getStarterPacks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_input>),
        "app.bsky.graph.getStarterPacks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>),
        "app.bsky.graph.getStarterPacks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters>),
        "app.bsky.graph.muteActor@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_input_schema>),
        "app.bsky.graph.muteActor@/defs/main/output" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_output>),
        "app.bsky.graph.muteActor@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_parameters>),
        "app.bsky.graph.unmuteActor@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema>),
        "app.bsky.graph.unmuteActor@/defs/main/output" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_output>),
        "app.bsky.graph.unmuteActor@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_parameters>),
        "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerPolicies__defs_labelerPolicies>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerPolicies__defs_labelerPolicies>),
        "app.bsky.labeler.defs#labelerView@/defs/labelerView" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerView__defs_labelerView>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerView__defs_labelerView>),
        "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerViewDetailed__defs_labelerViewDetailed>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerViewDetailed__defs_labelerViewDetailed>),
        "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerViewerState__defs_labelerViewerState>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerViewerState__defs_labelerViewerState>),
        "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription" => (decode_typed::<lexicon::app_bsky_notification_defs_activitySubscription__defs_activitySubscription>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_activitySubscription__defs_activitySubscription>),
        "app.bsky.notification.defs#chatPreference@/defs/chatPreference" => (decode_typed::<lexicon::app_bsky_notification_defs_chatPreference__defs_chatPreference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_chatPreference__defs_chatPreference>),
        "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference" => (decode_typed::<lexicon::app_bsky_notification_defs_filterablePreference__defs_filterablePreference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_filterablePreference__defs_filterablePreference>),
        "app.bsky.notification.defs#preference@/defs/preference" => (decode_typed::<lexicon::app_bsky_notification_defs_preference__defs_preference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_preference__defs_preference>),
        "app.bsky.notification.defs#preferences@/defs/preferences" => (decode_typed::<lexicon::app_bsky_notification_defs_preferences__defs_preferences>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_preferences__defs_preferences>),
        "app.bsky.notification.defs#recordDeleted@/defs/recordDeleted" => (decode_typed::<lexicon::app_bsky_notification_defs_recordDeleted__defs_recordDeleted>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_recordDeleted__defs_recordDeleted>),
        "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription" => (decode_typed::<lexicon::app_bsky_notification_defs_subjectActivitySubscription__defs_subjectActivitySubscription>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_subjectActivitySubscription__defs_subjectActivitySubscription>),
        "app.bsky.notification.getUnreadCount@/defs/main/input" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_input>),
        "app.bsky.notification.getUnreadCount@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>),
        "app.bsky.notification.getUnreadCount@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters>),
        "app.bsky.notification.listNotifications#notification@/defs/notification" => (decode_typed::<lexicon::app_bsky_notification_listNotifications_notification__defs_notification>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications_notification__defs_notification>),
        "app.bsky.notification.listNotifications@/defs/main/input" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_input>),
        "app.bsky.notification.listNotifications@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>),
        "app.bsky.notification.listNotifications@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_parameters>),
        "app.bsky.notification.registerPush@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_input_schema>),
        "app.bsky.notification.registerPush@/defs/main/output" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_output>),
        "app.bsky.notification.registerPush@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_parameters>),
        "app.bsky.notification.updateSeen@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_input_schema>),
        "app.bsky.notification.updateSeen@/defs/main/output" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_output>),
        "app.bsky.notification.updateSeen@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_parameters>),
        "app.bsky.richtext.facet#byteSlice@/defs/byteSlice" => (decode_typed::<lexicon::app_bsky_richtext_facet_byteSlice__defs_byteSlice>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_byteSlice__defs_byteSlice>),
        "app.bsky.richtext.facet#link@/defs/link" => (decode_typed::<lexicon::app_bsky_richtext_facet_link__defs_link>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_link__defs_link>),
        "app.bsky.richtext.facet#mention@/defs/mention" => (decode_typed::<lexicon::app_bsky_richtext_facet_mention__defs_mention>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_mention__defs_mention>),
        "app.bsky.richtext.facet#tag@/defs/tag" => (decode_typed::<lexicon::app_bsky_richtext_facet_tag__defs_tag>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_tag__defs_tag>),
        "app.bsky.richtext.facet@/defs/main" => (decode_typed::<lexicon::app_bsky_richtext_facet__defs_main>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet__defs_main>),
        "app.bsky.video.defs#jobStatus@/defs/jobStatus" => (decode_typed::<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>, decode_typed_defaults::<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>),
        "app.bsky.video.getJobStatus@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_input>),
        "app.bsky.video.getJobStatus@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>),
        "app.bsky.video.getJobStatus@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_parameters>),
        "app.bsky.video.getUploadLimits@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_input>),
        "app.bsky.video.getUploadLimits@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>),
        "app.bsky.video.getUploadLimits@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_parameters>),
        "app.bsky.video.uploadVideo@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_input>),
        "app.bsky.video.uploadVideo@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>),
        "app.bsky.video.uploadVideo@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_parameters>),
        "com.atproto.identity.resolveHandle@/defs/main/input" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_input>),
        "com.atproto.identity.resolveHandle@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>),
        "com.atproto.identity.resolveHandle@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_parameters>),
        "com.atproto.label.defs#label@/defs/label" => (decode_typed::<lexicon::com_atproto_label_defs_label__defs_label>, decode_typed_defaults::<lexicon::com_atproto_label_defs_label__defs_label>),
        "com.atproto.label.defs#labelValue@/defs/labelValue" => (decode_typed::<lexicon::com_atproto_label_defs_labelValue__defs_labelValue>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValue__defs_labelValue>),
        "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition" => (decode_typed::<lexicon::com_atproto_label_defs_labelValueDefinition__defs_labelValueDefinition>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValueDefinition__defs_labelValueDefinition>),
        "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings" => (decode_typed::<lexicon::com_atproto_label_defs_labelValueDefinitionStrings__defs_labelValueDefinitionStrings>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValueDefinitionStrings__defs_labelValueDefinitionStrings>),
        "com.atproto.label.defs#selfLabel@/defs/selfLabel" => (decode_typed::<lexicon::com_atproto_label_defs_selfLabel__defs_selfLabel>, decode_typed_defaults::<lexicon::com_atproto_label_defs_selfLabel__defs_selfLabel>),
        "com.atproto.label.defs#selfLabels@/defs/selfLabels" => (decode_typed::<lexicon::com_atproto_label_defs_selfLabels__defs_selfLabels>, decode_typed_defaults::<lexicon::com_atproto_label_defs_selfLabels__defs_selfLabels>),
        "com.atproto.moderation.defs#reasonType@/defs/reasonType" => (decode_typed::<lexicon::com_atproto_moderation_defs_reasonType__defs_reasonType>, decode_typed_defaults::<lexicon::com_atproto_moderation_defs_reasonType__defs_reasonType>),
        "com.atproto.moderation.defs#subjectType@/defs/subjectType" => (decode_typed::<lexicon::com_atproto_moderation_defs_subjectType__defs_subjectType>, decode_typed_defaults::<lexicon::com_atproto_moderation_defs_subjectType__defs_subjectType>),
        "com.atproto.repo.applyWrites#create@/defs/create" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_create__defs_create>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_create__defs_create>),
        "com.atproto.repo.applyWrites#createResult@/defs/createResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_createResult__defs_createResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_createResult__defs_createResult>),
        "com.atproto.repo.applyWrites#delete@/defs/delete" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_delete__defs_delete>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_delete__defs_delete>),
        "com.atproto.repo.applyWrites#deleteResult@/defs/deleteResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_deleteResult__defs_deleteResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_deleteResult__defs_deleteResult>),
        "com.atproto.repo.applyWrites#update@/defs/update" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_update__defs_update>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_update__defs_update>),
        "com.atproto.repo.applyWrites#updateResult@/defs/updateResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_updateResult__defs_updateResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_updateResult__defs_updateResult>),
        "com.atproto.repo.applyWrites@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_input_schema>),
        "com.atproto.repo.applyWrites@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>),
        "com.atproto.repo.applyWrites@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_parameters>),
        "com.atproto.repo.createRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_input_schema>),
        "com.atproto.repo.createRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>),
        "com.atproto.repo.createRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_parameters>),
        "com.atproto.repo.defs#commitMeta@/defs/commitMeta" => (decode_typed::<lexicon::com_atproto_repo_defs_commitMeta__defs_commitMeta>, decode_typed_defaults::<lexicon::com_atproto_repo_defs_commitMeta__defs_commitMeta>),
        "com.atproto.repo.deleteRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema>),
        "com.atproto.repo.deleteRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>),
        "com.atproto.repo.deleteRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_parameters>),
        "com.atproto.repo.describeRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_input>),
        "com.atproto.repo.describeRepo@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>),
        "com.atproto.repo.describeRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_parameters>),
        "com.atproto.repo.getRecord@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_input>),
        "com.atproto.repo.getRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>),
        "com.atproto.repo.getRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_parameters>),
        "com.atproto.repo.importRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_input>),
        "com.atproto.repo.importRepo@/defs/main/output" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_output>),
        "com.atproto.repo.importRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_parameters>),
        "com.atproto.repo.listRecords#record@/defs/record" => (decode_typed::<lexicon::com_atproto_repo_listRecords_record__defs_record>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords_record__defs_record>),
        "com.atproto.repo.listRecords@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_input>),
        "com.atproto.repo.listRecords@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>),
        "com.atproto.repo.listRecords@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_parameters>),
        "com.atproto.repo.putRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_input_schema>),
        "com.atproto.repo.putRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>),
        "com.atproto.repo.putRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_parameters>),
        "com.atproto.repo.strongRef@/defs/main" => (decode_typed::<lexicon::com_atproto_repo_strongRef__defs_main>, decode_typed_defaults::<lexicon::com_atproto_repo_strongRef__defs_main>),
        "com.atproto.repo.uploadBlob@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_input>),
        "com.atproto.repo.uploadBlob@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>),
        "com.atproto.repo.uploadBlob@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_parameters>),
        "com.atproto.server.createAccount@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_input_schema>),
        "com.atproto.server.createAccount@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_output_schema>),
        "com.atproto.server.createAccount@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_parameters>),
        "com.atproto.server.createSession@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_input_schema>),
        "com.atproto.server.createSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_output_schema>),
        "com.atproto.server.createSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_parameters>),
        "com.atproto.server.deleteSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_input>),
        "com.atproto.server.deleteSession@/defs/main/output" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_output>),
        "com.atproto.server.deleteSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_parameters>),
        "com.atproto.server.describeServer#contact@/defs/contact" => (decode_typed::<lexicon::com_atproto_server_describeServer_contact__defs_contact>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer_contact__defs_contact>),
        "com.atproto.server.describeServer#links@/defs/links" => (decode_typed::<lexicon::com_atproto_server_describeServer_links__defs_links>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer_links__defs_links>),
        "com.atproto.server.describeServer@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_input>),
        "com.atproto.server.describeServer@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_output_schema>),
        "com.atproto.server.describeServer@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_parameters>),
        "com.atproto.server.getServiceAuth@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_input>),
        "com.atproto.server.getServiceAuth@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>),
        "com.atproto.server.getServiceAuth@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_parameters>),
        "com.atproto.server.getSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_input>),
        "com.atproto.server.getSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_output_schema>),
        "com.atproto.server.getSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_parameters>),
        "com.atproto.server.refreshSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_input>),
        "com.atproto.server.refreshSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>),
        "com.atproto.server.refreshSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_parameters>),
        "com.atproto.sync.getBlob@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_input>),
        "com.atproto.sync.getBlob@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_output>),
        "com.atproto.sync.getBlob@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_parameters>),
        "com.atproto.sync.getRecord@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_input>),
        "com.atproto.sync.getRecord@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_output>),
        "com.atproto.sync.getRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_parameters>),
        "com.atproto.sync.getRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_input>),
        "com.atproto.sync.getRepo@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_output>),
        "com.atproto.sync.getRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_parameters>),
        "com.atproto.sync.subscribeRepos#account@/defs/account" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_account__defs_account>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_account__defs_account>),
        "com.atproto.sync.subscribeRepos#commit@/defs/commit" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_commit__defs_commit>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_commit__defs_commit>),
        "com.atproto.sync.subscribeRepos#identity@/defs/identity" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_identity__defs_identity>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_identity__defs_identity>),
        "com.atproto.sync.subscribeRepos#info@/defs/info" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_info__defs_info>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_info__defs_info>),
        "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_repoOp__defs_repoOp>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_repoOp__defs_repoOp>),
        "com.atproto.sync.subscribeRepos#sync@/defs/sync" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_sync__defs_sync>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_sync__defs_sync>),
        "com.atproto.sync.subscribeRepos@/defs/main/message/schema" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema>),
        "neco.atproto.xrpc#errorBody@/defs/errorBody" => (decode_typed::<lexicon::neco_atproto_xrpc_errorBody__defs_errorBody>, decode_typed_defaults::<lexicon::neco_atproto_xrpc_errorBody__defs_errorBody>),
        _ => (decode_graph_json, decode_graph_json_defaults),
    };
    CodecLookup::Codec(Codec { type_id: descriptor.type_id, descriptor, decode, decode_with_defaults })
}
pub fn initialize() -> Result<Context, necoherence::semantic_exchange::GenerationFailure> {
    let generation = lexicon::initialize_from_bytes(LEXICON_GRAPH_GZ)
        .map_err(|err| necoherence::semantic_exchange::GenerationFailure::Encoding(err.to_string()))?;
    Ok(Context { generation })
}
#[derive(Debug, Clone, Deserialize)]
pub struct GraphemeComponent { pub unicode_version: String, pub uax29_revision: String, pub cluster_profile: String }
#[derive(Debug, Clone, Deserialize)]
pub struct GraphemeSource { pub role: String, pub origin: Origin }
#[derive(Debug, Clone, Deserialize)]
pub struct GraphemeProfile { pub component: GraphemeComponent, pub table_sha256: String, pub sources: Vec<GraphemeSource> }
pub fn grapheme_profile(context: &Context) -> Result<GraphemeProfile, RuntimeFailure> {
    let rules = context.graph().profile.grapheme_rules.as_ref().ok_or_else(|| rt::representation("MissingGraphemeRules"))?;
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
pub fn grapheme_count(context: &Context, text: &str) -> Result<usize, RuntimeFailure> {
    let rules = context.graph().profile.grapheme_rules.as_ref().ok_or_else(|| rt::representation("MissingGraphemeRules"))?;
    Ok(necoherence::semantic_validation::grapheme_count(rules, text))
}
pub fn validate_record_key<'a>(context: &Context, type_id: &str, key: &'a str) -> Result<&'a str, RuntimeFailure> {
    let library = library().map_err(|cause| rt::representation(format!("record metadata: {cause}")))?;
    let record = library.records.iter().find(|record| record["type_id"].as_str() == Some(type_id)).ok_or_else(|| rt::representation(format!("RecordType: {type_id}")))?;
    let rule = record["key_rule"].as_str().ok_or_else(|| rt::representation("record key rule"))?;
    let specialized = match rule { "any" => true, "tid" | "nsid" => recognize_format(context, &format!("key:{rule}"), key) == Some(true), _ => rule.strip_prefix("literal:") == Some(key) };
    if recognize_format(context, "record-key", key) != Some(true) || !specialized { return Err(rt::representation(format!("InvalidRecordKey: {type_id}: {key}"))); }
    Ok(key)
}
pub fn materialization_manifest() -> rt::MaterializationManifest { lexicon::materialization_manifest() }
pub fn materialization_requirement() -> rt::MaterializationRequirement { lexicon::materialization_requirement() }
pub fn lookup_definition(target_id: &str) -> rt::MaterializationLookup<rt::MaterializedDefinition> { lexicon::lookup_definition(target_id) }
pub fn lookup_type(context: &Context, target_id: &str) -> Result<rt::MaterializationLookup<rt::MaterializedType>, RuntimeFailure> {
    let wire_cx = context.wire_context()?;
    Ok(lexicon::lookup_type(&wire_cx, target_id))
}
pub fn validate_value(context: &Context, target_id: &str, value: &rt::JsonValue) -> Result<(), RuntimeFailure> {
    let mut wire_cx = context.wire_context()?;
    wire_cx.validate_value(target_id, value)
}
pub fn initialize_with_requirement(context: &Context, expected: &rt::MaterializationRequirement) -> Result<rt::CheckedMaterializationScope, rt::MaterializationAdmissionFailure> {
    lexicon::initialize_with_requirement(context.generation(), expected)
}
