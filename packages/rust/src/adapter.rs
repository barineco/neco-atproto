use crate::lexicon;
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
pub const REFRESH_AUTH_OPERATIONS: &[&str] = &["com.atproto.server.deleteSession", "com.atproto.server.refreshSession"];
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub fn library() -> Result<AdapterLibrary, AdapterLoadFailure> {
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
        "app.bsky.actor.defs#adultContentPref@/defs/adultContentPref" => (decode_typed::<lexicon::app_bsky_actor_defs_adultContentPref__defs_adultContentPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_adultContentPref__defs_adultContentPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_adultContentPref__defs_adultContentPref>),
        "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide" => (decode_typed::<lexicon::app_bsky_actor_defs_bskyAppProgressGuide__defs_bskyAppProgressGuide>, decode_value_typed::<lexicon::app_bsky_actor_defs_bskyAppProgressGuide__defs_bskyAppProgressGuide>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_bskyAppProgressGuide__defs_bskyAppProgressGuide>),
        "app.bsky.actor.defs#bskyAppStatePref@/defs/bskyAppStatePref" => (decode_typed::<lexicon::app_bsky_actor_defs_bskyAppStatePref__defs_bskyAppStatePref>, decode_value_typed::<lexicon::app_bsky_actor_defs_bskyAppStatePref__defs_bskyAppStatePref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_bskyAppStatePref__defs_bskyAppStatePref>),
        "app.bsky.actor.defs#contentLabelPref@/defs/contentLabelPref" => (decode_typed::<lexicon::app_bsky_actor_defs_contentLabelPref__defs_contentLabelPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_contentLabelPref__defs_contentLabelPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_contentLabelPref__defs_contentLabelPref>),
        "app.bsky.actor.defs#declaredAgePref@/defs/declaredAgePref" => (decode_typed::<lexicon::app_bsky_actor_defs_declaredAgePref__defs_declaredAgePref>, decode_value_typed::<lexicon::app_bsky_actor_defs_declaredAgePref__defs_declaredAgePref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_declaredAgePref__defs_declaredAgePref>),
        "app.bsky.actor.defs#feedViewPref@/defs/feedViewPref" => (decode_typed::<lexicon::app_bsky_actor_defs_feedViewPref__defs_feedViewPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_feedViewPref__defs_feedViewPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_feedViewPref__defs_feedViewPref>),
        "app.bsky.actor.defs#hiddenPostsPref@/defs/hiddenPostsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_hiddenPostsPref__defs_hiddenPostsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_hiddenPostsPref__defs_hiddenPostsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_hiddenPostsPref__defs_hiddenPostsPref>),
        "app.bsky.actor.defs#interestsPref@/defs/interestsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_interestsPref__defs_interestsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_interestsPref__defs_interestsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_interestsPref__defs_interestsPref>),
        "app.bsky.actor.defs#knownFollowers@/defs/knownFollowers" => (decode_typed::<lexicon::app_bsky_actor_defs_knownFollowers__defs_knownFollowers>, decode_value_typed::<lexicon::app_bsky_actor_defs_knownFollowers__defs_knownFollowers>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_knownFollowers__defs_knownFollowers>),
        "app.bsky.actor.defs#labelerPrefItem@/defs/labelerPrefItem" => (decode_typed::<lexicon::app_bsky_actor_defs_labelerPrefItem__defs_labelerPrefItem>, decode_value_typed::<lexicon::app_bsky_actor_defs_labelerPrefItem__defs_labelerPrefItem>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_labelerPrefItem__defs_labelerPrefItem>),
        "app.bsky.actor.defs#labelersPref@/defs/labelersPref" => (decode_typed::<lexicon::app_bsky_actor_defs_labelersPref__defs_labelersPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_labelersPref__defs_labelersPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_labelersPref__defs_labelersPref>),
        "app.bsky.actor.defs#liveEventPreferences@/defs/liveEventPreferences" => (decode_typed::<lexicon::app_bsky_actor_defs_liveEventPreferences__defs_liveEventPreferences>, decode_value_typed::<lexicon::app_bsky_actor_defs_liveEventPreferences__defs_liveEventPreferences>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_liveEventPreferences__defs_liveEventPreferences>),
        "app.bsky.actor.defs#mutedWord@/defs/mutedWord" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWord__defs_mutedWord>, decode_value_typed::<lexicon::app_bsky_actor_defs_mutedWord__defs_mutedWord>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWord__defs_mutedWord>),
        "app.bsky.actor.defs#mutedWordTarget@/defs/mutedWordTarget" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWordTarget__defs_mutedWordTarget>, decode_value_typed::<lexicon::app_bsky_actor_defs_mutedWordTarget__defs_mutedWordTarget>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWordTarget__defs_mutedWordTarget>),
        "app.bsky.actor.defs#mutedWordsPref@/defs/mutedWordsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_mutedWordsPref__defs_mutedWordsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_mutedWordsPref__defs_mutedWordsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_mutedWordsPref__defs_mutedWordsPref>),
        "app.bsky.actor.defs#nux@/defs/nux" => (decode_typed::<lexicon::app_bsky_actor_defs_nux__defs_nux>, decode_value_typed::<lexicon::app_bsky_actor_defs_nux__defs_nux>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_nux__defs_nux>),
        "app.bsky.actor.defs#personalDetailsPref@/defs/personalDetailsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_personalDetailsPref__defs_personalDetailsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_personalDetailsPref__defs_personalDetailsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_personalDetailsPref__defs_personalDetailsPref>),
        "app.bsky.actor.defs#postInteractionSettingsPref@/defs/postInteractionSettingsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_postInteractionSettingsPref__defs_postInteractionSettingsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_postInteractionSettingsPref__defs_postInteractionSettingsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_postInteractionSettingsPref__defs_postInteractionSettingsPref>),
        "app.bsky.actor.defs#preferences@/defs/preferences" => (decode_typed::<lexicon::app_bsky_actor_defs_preferences__defs_preferences>, decode_value_typed::<lexicon::app_bsky_actor_defs_preferences__defs_preferences>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_preferences__defs_preferences>),
        "app.bsky.actor.defs#profileAssociated@/defs/profileAssociated" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociated__defs_profileAssociated>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileAssociated__defs_profileAssociated>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociated__defs_profileAssociated>),
        "app.bsky.actor.defs#profileAssociatedActivitySubscription@/defs/profileAssociatedActivitySubscription" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedActivitySubscription__defs_profileAssociatedActivitySubscription>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileAssociatedActivitySubscription__defs_profileAssociatedActivitySubscription>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedActivitySubscription__defs_profileAssociatedActivitySubscription>),
        "app.bsky.actor.defs#profileAssociatedChat@/defs/profileAssociatedChat" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedChat__defs_profileAssociatedChat>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileAssociatedChat__defs_profileAssociatedChat>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedChat__defs_profileAssociatedChat>),
        "app.bsky.actor.defs#profileAssociatedGerm@/defs/profileAssociatedGerm" => (decode_typed::<lexicon::app_bsky_actor_defs_profileAssociatedGerm__defs_profileAssociatedGerm>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileAssociatedGerm__defs_profileAssociatedGerm>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileAssociatedGerm__defs_profileAssociatedGerm>),
        "app.bsky.actor.defs#profileView@/defs/profileView" => (decode_typed::<lexicon::app_bsky_actor_defs_profileView__defs_profileView>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileView__defs_profileView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileView__defs_profileView>),
        "app.bsky.actor.defs#profileViewBasic@/defs/profileViewBasic" => (decode_typed::<lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileViewBasic__defs_profileViewBasic>),
        "app.bsky.actor.defs#profileViewDetailed@/defs/profileViewDetailed" => (decode_typed::<lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed>, decode_value_typed::<lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_profileViewDetailed__defs_profileViewDetailed>),
        "app.bsky.actor.defs#savedFeed@/defs/savedFeed" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeed__defs_savedFeed>, decode_value_typed::<lexicon::app_bsky_actor_defs_savedFeed__defs_savedFeed>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeed__defs_savedFeed>),
        "app.bsky.actor.defs#savedFeedsPref@/defs/savedFeedsPref" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeedsPref__defs_savedFeedsPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_savedFeedsPref__defs_savedFeedsPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeedsPref__defs_savedFeedsPref>),
        "app.bsky.actor.defs#savedFeedsPrefV2@/defs/savedFeedsPrefV2" => (decode_typed::<lexicon::app_bsky_actor_defs_savedFeedsPrefV2__defs_savedFeedsPrefV2>, decode_value_typed::<lexicon::app_bsky_actor_defs_savedFeedsPrefV2__defs_savedFeedsPrefV2>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_savedFeedsPrefV2__defs_savedFeedsPrefV2>),
        "app.bsky.actor.defs#statusView@/defs/statusView" => (decode_typed::<lexicon::app_bsky_actor_defs_statusView__defs_statusView>, decode_value_typed::<lexicon::app_bsky_actor_defs_statusView__defs_statusView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_statusView__defs_statusView>),
        "app.bsky.actor.defs#threadViewPref@/defs/threadViewPref" => (decode_typed::<lexicon::app_bsky_actor_defs_threadViewPref__defs_threadViewPref>, decode_value_typed::<lexicon::app_bsky_actor_defs_threadViewPref__defs_threadViewPref>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_threadViewPref__defs_threadViewPref>),
        "app.bsky.actor.defs#verificationPrefs@/defs/verificationPrefs" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationPrefs__defs_verificationPrefs>, decode_value_typed::<lexicon::app_bsky_actor_defs_verificationPrefs__defs_verificationPrefs>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationPrefs__defs_verificationPrefs>),
        "app.bsky.actor.defs#verificationState@/defs/verificationState" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationState__defs_verificationState>, decode_value_typed::<lexicon::app_bsky_actor_defs_verificationState__defs_verificationState>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationState__defs_verificationState>),
        "app.bsky.actor.defs#verificationView@/defs/verificationView" => (decode_typed::<lexicon::app_bsky_actor_defs_verificationView__defs_verificationView>, decode_value_typed::<lexicon::app_bsky_actor_defs_verificationView__defs_verificationView>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_verificationView__defs_verificationView>),
        "app.bsky.actor.defs#viewerState@/defs/viewerState" => (decode_typed::<lexicon::app_bsky_actor_defs_viewerState__defs_viewerState>, decode_value_typed::<lexicon::app_bsky_actor_defs_viewerState__defs_viewerState>, decode_typed_defaults::<lexicon::app_bsky_actor_defs_viewerState__defs_viewerState>),
        "app.bsky.actor.getPreferences@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_input>),
        "app.bsky.actor.getPreferences@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_output_schema>),
        "app.bsky.actor.getPreferences@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_getPreferences__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getPreferences__defs_main_parameters>),
        "app.bsky.actor.getProfile@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_getProfile__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_input>),
        "app.bsky.actor.getProfile@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>),
        "app.bsky.actor.getProfile@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getProfile__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_getProfile__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfile__defs_main_parameters>),
        "app.bsky.actor.getProfiles@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_input>),
        "app.bsky.actor.getProfiles@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_output_schema>),
        "app.bsky.actor.getProfiles@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_getProfiles__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getProfiles__defs_main_parameters>),
        "app.bsky.actor.getSuggestions@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_input>),
        "app.bsky.actor.getSuggestions@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_output_schema>),
        "app.bsky.actor.getSuggestions@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_getSuggestions__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_getSuggestions__defs_main_parameters>),
        "app.bsky.actor.putPreferences@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_input_schema>),
        "app.bsky.actor.putPreferences@/defs/main/output" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_output>, decode_value_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_output>),
        "app.bsky.actor.putPreferences@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_putPreferences__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_putPreferences__defs_main_parameters>),
        "app.bsky.actor.searchActors@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_searchActors__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_input>),
        "app.bsky.actor.searchActors@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_output_schema>),
        "app.bsky.actor.searchActors@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_searchActors__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_searchActors__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActors__defs_main_parameters>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/input" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_input>, decode_value_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_input>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_output_schema>),
        "app.bsky.actor.searchActorsTypeahead@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_actor_searchActorsTypeahead__defs_main_parameters>),
        "app.bsky.bookmark.createBookmark@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_input_schema>),
        "app.bsky.bookmark.createBookmark@/defs/main/output" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_output>, decode_value_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_output>),
        "app.bsky.bookmark.createBookmark@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_bookmark_createBookmark__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_createBookmark__defs_main_parameters>),
        "app.bsky.bookmark.defs#bookmark@/defs/bookmark" => (decode_typed::<lexicon::app_bsky_bookmark_defs_bookmark__defs_bookmark>, decode_value_typed::<lexicon::app_bsky_bookmark_defs_bookmark__defs_bookmark>, decode_typed_defaults::<lexicon::app_bsky_bookmark_defs_bookmark__defs_bookmark>),
        "app.bsky.bookmark.defs#bookmarkView@/defs/bookmarkView" => (decode_typed::<lexicon::app_bsky_bookmark_defs_bookmarkView__defs_bookmarkView>, decode_value_typed::<lexicon::app_bsky_bookmark_defs_bookmarkView__defs_bookmarkView>, decode_typed_defaults::<lexicon::app_bsky_bookmark_defs_bookmarkView__defs_bookmarkView>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_input_schema>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/output" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_output>, decode_value_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_output>),
        "app.bsky.bookmark.deleteBookmark@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_deleteBookmark__defs_main_parameters>),
        "app.bsky.bookmark.getBookmarks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_input>, decode_value_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_input>),
        "app.bsky.bookmark.getBookmarks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_output_schema>),
        "app.bsky.bookmark.getBookmarks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_bookmark_getBookmarks__defs_main_parameters>),
        "app.bsky.embed.defs#aspectRatio@/defs/aspectRatio" => (decode_typed::<lexicon::app_bsky_embed_defs_aspectRatio__defs_aspectRatio>, decode_value_typed::<lexicon::app_bsky_embed_defs_aspectRatio__defs_aspectRatio>, decode_typed_defaults::<lexicon::app_bsky_embed_defs_aspectRatio__defs_aspectRatio>),
        "app.bsky.embed.external#colorRGB@/defs/colorRGB" => (decode_typed::<lexicon::app_bsky_embed_external_colorRGB__defs_colorRGB>, decode_value_typed::<lexicon::app_bsky_embed_external_colorRGB__defs_colorRGB>, decode_typed_defaults::<lexicon::app_bsky_embed_external_colorRGB__defs_colorRGB>),
        "app.bsky.embed.external#external@/defs/external" => (decode_typed::<lexicon::app_bsky_embed_external_external__defs_external>, decode_value_typed::<lexicon::app_bsky_embed_external_external__defs_external>, decode_typed_defaults::<lexicon::app_bsky_embed_external_external__defs_external>),
        "app.bsky.embed.external#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_external_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_external_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_external_view__defs_view>),
        "app.bsky.embed.external#viewExternal@/defs/viewExternal" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternal__defs_viewExternal>, decode_value_typed::<lexicon::app_bsky_embed_external_viewExternal__defs_viewExternal>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternal__defs_viewExternal>),
        "app.bsky.embed.external#viewExternalSource@/defs/viewExternalSource" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternalSource__defs_viewExternalSource>, decode_value_typed::<lexicon::app_bsky_embed_external_viewExternalSource__defs_viewExternalSource>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternalSource__defs_viewExternalSource>),
        "app.bsky.embed.external#viewExternalSourceTheme@/defs/viewExternalSourceTheme" => (decode_typed::<lexicon::app_bsky_embed_external_viewExternalSourceTheme__defs_viewExternalSourceTheme>, decode_value_typed::<lexicon::app_bsky_embed_external_viewExternalSourceTheme__defs_viewExternalSourceTheme>, decode_typed_defaults::<lexicon::app_bsky_embed_external_viewExternalSourceTheme__defs_viewExternalSourceTheme>),
        "app.bsky.embed.external@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_external__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_external__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_external__defs_main>),
        "app.bsky.embed.gallery#image@/defs/image" => (decode_typed::<lexicon::app_bsky_embed_gallery_image__defs_image>, decode_value_typed::<lexicon::app_bsky_embed_gallery_image__defs_image>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_image__defs_image>),
        "app.bsky.embed.gallery#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_gallery_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_gallery_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_view__defs_view>),
        "app.bsky.embed.gallery#viewImage@/defs/viewImage" => (decode_typed::<lexicon::app_bsky_embed_gallery_viewImage__defs_viewImage>, decode_value_typed::<lexicon::app_bsky_embed_gallery_viewImage__defs_viewImage>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery_viewImage__defs_viewImage>),
        "app.bsky.embed.gallery@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_gallery__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_gallery__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_gallery__defs_main>),
        "app.bsky.embed.images#image@/defs/image" => (decode_typed::<lexicon::app_bsky_embed_images_image__defs_image>, decode_value_typed::<lexicon::app_bsky_embed_images_image__defs_image>, decode_typed_defaults::<lexicon::app_bsky_embed_images_image__defs_image>),
        "app.bsky.embed.images#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_images_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_images_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_images_view__defs_view>),
        "app.bsky.embed.images#viewImage@/defs/viewImage" => (decode_typed::<lexicon::app_bsky_embed_images_viewImage__defs_viewImage>, decode_value_typed::<lexicon::app_bsky_embed_images_viewImage__defs_viewImage>, decode_typed_defaults::<lexicon::app_bsky_embed_images_viewImage__defs_viewImage>),
        "app.bsky.embed.images@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_images__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_images__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_images__defs_main>),
        "app.bsky.embed.record#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_record_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_record_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_record_view__defs_view>),
        "app.bsky.embed.record#viewBlocked@/defs/viewBlocked" => (decode_typed::<lexicon::app_bsky_embed_record_viewBlocked__defs_viewBlocked>, decode_value_typed::<lexicon::app_bsky_embed_record_viewBlocked__defs_viewBlocked>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewBlocked__defs_viewBlocked>),
        "app.bsky.embed.record#viewDetached@/defs/viewDetached" => (decode_typed::<lexicon::app_bsky_embed_record_viewDetached__defs_viewDetached>, decode_value_typed::<lexicon::app_bsky_embed_record_viewDetached__defs_viewDetached>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewDetached__defs_viewDetached>),
        "app.bsky.embed.record#viewNotFound@/defs/viewNotFound" => (decode_typed::<lexicon::app_bsky_embed_record_viewNotFound__defs_viewNotFound>, decode_value_typed::<lexicon::app_bsky_embed_record_viewNotFound__defs_viewNotFound>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewNotFound__defs_viewNotFound>),
        "app.bsky.embed.record#viewRecord@/defs/viewRecord" => (decode_typed::<lexicon::app_bsky_embed_record_viewRecord__defs_viewRecord>, decode_value_typed::<lexicon::app_bsky_embed_record_viewRecord__defs_viewRecord>, decode_typed_defaults::<lexicon::app_bsky_embed_record_viewRecord__defs_viewRecord>),
        "app.bsky.embed.record@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_record__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_record__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_record__defs_main>),
        "app.bsky.embed.recordWithMedia#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_recordWithMedia_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_recordWithMedia_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_recordWithMedia_view__defs_view>),
        "app.bsky.embed.recordWithMedia@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_recordWithMedia__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_recordWithMedia__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_recordWithMedia__defs_main>),
        "app.bsky.embed.video#caption@/defs/caption" => (decode_typed::<lexicon::app_bsky_embed_video_caption__defs_caption>, decode_value_typed::<lexicon::app_bsky_embed_video_caption__defs_caption>, decode_typed_defaults::<lexicon::app_bsky_embed_video_caption__defs_caption>),
        "app.bsky.embed.video#view@/defs/view" => (decode_typed::<lexicon::app_bsky_embed_video_view__defs_view>, decode_value_typed::<lexicon::app_bsky_embed_video_view__defs_view>, decode_typed_defaults::<lexicon::app_bsky_embed_video_view__defs_view>),
        "app.bsky.embed.video@/defs/main" => (decode_typed::<lexicon::app_bsky_embed_video__defs_main>, decode_value_typed::<lexicon::app_bsky_embed_video__defs_main>, decode_typed_defaults::<lexicon::app_bsky_embed_video__defs_main>),
        "app.bsky.feed.defs#blockedAuthor@/defs/blockedAuthor" => (decode_typed::<lexicon::app_bsky_feed_defs_blockedAuthor__defs_blockedAuthor>, decode_value_typed::<lexicon::app_bsky_feed_defs_blockedAuthor__defs_blockedAuthor>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_blockedAuthor__defs_blockedAuthor>),
        "app.bsky.feed.defs#blockedPost@/defs/blockedPost" => (decode_typed::<lexicon::app_bsky_feed_defs_blockedPost__defs_blockedPost>, decode_value_typed::<lexicon::app_bsky_feed_defs_blockedPost__defs_blockedPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_blockedPost__defs_blockedPost>),
        "app.bsky.feed.defs#feedViewPost@/defs/feedViewPost" => (decode_typed::<lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost>, decode_value_typed::<lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_feedViewPost__defs_feedViewPost>),
        "app.bsky.feed.defs#generatorView@/defs/generatorView" => (decode_typed::<lexicon::app_bsky_feed_defs_generatorView__defs_generatorView>, decode_value_typed::<lexicon::app_bsky_feed_defs_generatorView__defs_generatorView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_generatorView__defs_generatorView>),
        "app.bsky.feed.defs#generatorViewerState@/defs/generatorViewerState" => (decode_typed::<lexicon::app_bsky_feed_defs_generatorViewerState__defs_generatorViewerState>, decode_value_typed::<lexicon::app_bsky_feed_defs_generatorViewerState__defs_generatorViewerState>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_generatorViewerState__defs_generatorViewerState>),
        "app.bsky.feed.defs#interaction@/defs/interaction" => (decode_typed::<lexicon::app_bsky_feed_defs_interaction__defs_interaction>, decode_value_typed::<lexicon::app_bsky_feed_defs_interaction__defs_interaction>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_interaction__defs_interaction>),
        "app.bsky.feed.defs#knownLikers@/defs/knownLikers" => (decode_typed::<lexicon::app_bsky_feed_defs_knownLikers__defs_knownLikers>, decode_value_typed::<lexicon::app_bsky_feed_defs_knownLikers__defs_knownLikers>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_knownLikers__defs_knownLikers>),
        "app.bsky.feed.defs#notFoundPost@/defs/notFoundPost" => (decode_typed::<lexicon::app_bsky_feed_defs_notFoundPost__defs_notFoundPost>, decode_value_typed::<lexicon::app_bsky_feed_defs_notFoundPost__defs_notFoundPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_notFoundPost__defs_notFoundPost>),
        "app.bsky.feed.defs#postView@/defs/postView" => (decode_typed::<lexicon::app_bsky_feed_defs_postView__defs_postView>, decode_value_typed::<lexicon::app_bsky_feed_defs_postView__defs_postView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_postView__defs_postView>),
        "app.bsky.feed.defs#reasonPin@/defs/reasonPin" => (decode_typed::<lexicon::app_bsky_feed_defs_reasonPin__defs_reasonPin>, decode_value_typed::<lexicon::app_bsky_feed_defs_reasonPin__defs_reasonPin>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_reasonPin__defs_reasonPin>),
        "app.bsky.feed.defs#reasonRepost@/defs/reasonRepost" => (decode_typed::<lexicon::app_bsky_feed_defs_reasonRepost__defs_reasonRepost>, decode_value_typed::<lexicon::app_bsky_feed_defs_reasonRepost__defs_reasonRepost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_reasonRepost__defs_reasonRepost>),
        "app.bsky.feed.defs#replyRef@/defs/replyRef" => (decode_typed::<lexicon::app_bsky_feed_defs_replyRef__defs_replyRef>, decode_value_typed::<lexicon::app_bsky_feed_defs_replyRef__defs_replyRef>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_replyRef__defs_replyRef>),
        "app.bsky.feed.defs#skeletonFeedPost@/defs/skeletonFeedPost" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonFeedPost__defs_skeletonFeedPost>, decode_value_typed::<lexicon::app_bsky_feed_defs_skeletonFeedPost__defs_skeletonFeedPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonFeedPost__defs_skeletonFeedPost>),
        "app.bsky.feed.defs#skeletonReasonPin@/defs/skeletonReasonPin" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonReasonPin__defs_skeletonReasonPin>, decode_value_typed::<lexicon::app_bsky_feed_defs_skeletonReasonPin__defs_skeletonReasonPin>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonReasonPin__defs_skeletonReasonPin>),
        "app.bsky.feed.defs#skeletonReasonRepost@/defs/skeletonReasonRepost" => (decode_typed::<lexicon::app_bsky_feed_defs_skeletonReasonRepost__defs_skeletonReasonRepost>, decode_value_typed::<lexicon::app_bsky_feed_defs_skeletonReasonRepost__defs_skeletonReasonRepost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_skeletonReasonRepost__defs_skeletonReasonRepost>),
        "app.bsky.feed.defs#threadContext@/defs/threadContext" => (decode_typed::<lexicon::app_bsky_feed_defs_threadContext__defs_threadContext>, decode_value_typed::<lexicon::app_bsky_feed_defs_threadContext__defs_threadContext>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadContext__defs_threadContext>),
        "app.bsky.feed.defs#threadViewPost@/defs/threadViewPost" => (decode_typed::<lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost>, decode_value_typed::<lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadViewPost__defs_threadViewPost>),
        "app.bsky.feed.defs#threadgateView@/defs/threadgateView" => (decode_typed::<lexicon::app_bsky_feed_defs_threadgateView__defs_threadgateView>, decode_value_typed::<lexicon::app_bsky_feed_defs_threadgateView__defs_threadgateView>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_threadgateView__defs_threadgateView>),
        "app.bsky.feed.defs#viewerState@/defs/viewerState" => (decode_typed::<lexicon::app_bsky_feed_defs_viewerState__defs_viewerState>, decode_value_typed::<lexicon::app_bsky_feed_defs_viewerState__defs_viewerState>, decode_typed_defaults::<lexicon::app_bsky_feed_defs_viewerState__defs_viewerState>),
        "app.bsky.feed.getAuthorFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_input>),
        "app.bsky.feed.getAuthorFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_output_schema>),
        "app.bsky.feed.getAuthorFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters>),
        "app.bsky.feed.getFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_input>),
        "app.bsky.feed.getFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_output_schema>),
        "app.bsky.feed.getFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeed__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeed__defs_main_parameters>),
        "app.bsky.feed.getFeedGenerator@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_input>),
        "app.bsky.feed.getFeedGenerator@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_output_schema>),
        "app.bsky.feed.getFeedGenerator@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerator__defs_main_parameters>),
        "app.bsky.feed.getFeedGenerators@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_input>),
        "app.bsky.feed.getFeedGenerators@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_output_schema>),
        "app.bsky.feed.getFeedGenerators@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getFeedGenerators__defs_main_parameters>),
        "app.bsky.feed.getLikes#like@/defs/like" => (decode_typed::<lexicon::app_bsky_feed_getLikes_like__defs_like>, decode_value_typed::<lexicon::app_bsky_feed_getLikes_like__defs_like>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes_like__defs_like>),
        "app.bsky.feed.getLikes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getLikes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_input>),
        "app.bsky.feed.getLikes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_output_schema>),
        "app.bsky.feed.getLikes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getLikes__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getLikes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getLikes__defs_main_parameters>),
        "app.bsky.feed.getListFeed@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_input>),
        "app.bsky.feed.getListFeed@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_output_schema>),
        "app.bsky.feed.getListFeed@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getListFeed__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getListFeed__defs_main_parameters>),
        "app.bsky.feed.getPostThread@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_input>),
        "app.bsky.feed.getPostThread@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema>),
        "app.bsky.feed.getPostThread@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getPostThread__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getPostThread__defs_main_parameters>),
        "app.bsky.feed.getPosts@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getPosts__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_input>),
        "app.bsky.feed.getPosts@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_output_schema>),
        "app.bsky.feed.getPosts@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getPosts__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getPosts__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getPosts__defs_main_parameters>),
        "app.bsky.feed.getQuotes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_input>),
        "app.bsky.feed.getQuotes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_output_schema>),
        "app.bsky.feed.getQuotes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getQuotes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getQuotes__defs_main_parameters>),
        "app.bsky.feed.getRepostedBy@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_input>),
        "app.bsky.feed.getRepostedBy@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_output_schema>),
        "app.bsky.feed.getRepostedBy@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getRepostedBy__defs_main_parameters>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_input>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_output_schema>),
        "app.bsky.feed.getSuggestedFeeds@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getSuggestedFeeds__defs_main_parameters>),
        "app.bsky.feed.getTimeline@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_input>),
        "app.bsky.feed.getTimeline@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema>),
        "app.bsky.feed.getTimeline@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_getTimeline__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_getTimeline__defs_main_parameters>),
        "app.bsky.feed.post#entity@/defs/entity" => (decode_typed::<lexicon::app_bsky_feed_post_entity__defs_entity>, decode_value_typed::<lexicon::app_bsky_feed_post_entity__defs_entity>, decode_typed_defaults::<lexicon::app_bsky_feed_post_entity__defs_entity>),
        "app.bsky.feed.post#replyRef@/defs/replyRef" => (decode_typed::<lexicon::app_bsky_feed_post_replyRef__defs_replyRef>, decode_value_typed::<lexicon::app_bsky_feed_post_replyRef__defs_replyRef>, decode_typed_defaults::<lexicon::app_bsky_feed_post_replyRef__defs_replyRef>),
        "app.bsky.feed.post#textSlice@/defs/textSlice" => (decode_typed::<lexicon::app_bsky_feed_post_textSlice__defs_textSlice>, decode_value_typed::<lexicon::app_bsky_feed_post_textSlice__defs_textSlice>, decode_typed_defaults::<lexicon::app_bsky_feed_post_textSlice__defs_textSlice>),
        "app.bsky.feed.post@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_post__defs_main>, decode_value_typed::<lexicon::app_bsky_feed_post__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_post__defs_main>),
        "app.bsky.feed.postgate#disableRule@/defs/disableRule" => (decode_typed::<lexicon::app_bsky_feed_postgate_disableRule__defs_disableRule>, decode_value_typed::<lexicon::app_bsky_feed_postgate_disableRule__defs_disableRule>, decode_typed_defaults::<lexicon::app_bsky_feed_postgate_disableRule__defs_disableRule>),
        "app.bsky.feed.postgate@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_postgate__defs_main>, decode_value_typed::<lexicon::app_bsky_feed_postgate__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_postgate__defs_main>),
        "app.bsky.feed.searchPosts@/defs/main/input" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_input>, decode_value_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_input>),
        "app.bsky.feed.searchPosts@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_output_schema>),
        "app.bsky.feed.searchPosts@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_searchPosts__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_searchPosts__defs_main_parameters>),
        "app.bsky.feed.sendInteractions@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_input_schema>),
        "app.bsky.feed.sendInteractions@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_output_schema>),
        "app.bsky.feed.sendInteractions@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_feed_sendInteractions__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_feed_sendInteractions__defs_main_parameters>),
        "app.bsky.feed.threadgate#followerRule@/defs/followerRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_followerRule__defs_followerRule>, decode_value_typed::<lexicon::app_bsky_feed_threadgate_followerRule__defs_followerRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_followerRule__defs_followerRule>),
        "app.bsky.feed.threadgate#followingRule@/defs/followingRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_followingRule__defs_followingRule>, decode_value_typed::<lexicon::app_bsky_feed_threadgate_followingRule__defs_followingRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_followingRule__defs_followingRule>),
        "app.bsky.feed.threadgate#listRule@/defs/listRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_listRule__defs_listRule>, decode_value_typed::<lexicon::app_bsky_feed_threadgate_listRule__defs_listRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_listRule__defs_listRule>),
        "app.bsky.feed.threadgate#mentionRule@/defs/mentionRule" => (decode_typed::<lexicon::app_bsky_feed_threadgate_mentionRule__defs_mentionRule>, decode_value_typed::<lexicon::app_bsky_feed_threadgate_mentionRule__defs_mentionRule>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate_mentionRule__defs_mentionRule>),
        "app.bsky.feed.threadgate@/defs/main" => (decode_typed::<lexicon::app_bsky_feed_threadgate__defs_main>, decode_value_typed::<lexicon::app_bsky_feed_threadgate__defs_main>, decode_typed_defaults::<lexicon::app_bsky_feed_threadgate__defs_main>),
        "app.bsky.graph.block@/defs/main" => (decode_typed::<lexicon::app_bsky_graph_block__defs_main>, decode_value_typed::<lexicon::app_bsky_graph_block__defs_main>, decode_typed_defaults::<lexicon::app_bsky_graph_block__defs_main>),
        "app.bsky.graph.defs#listItemView@/defs/listItemView" => (decode_typed::<lexicon::app_bsky_graph_defs_listItemView__defs_listItemView>, decode_value_typed::<lexicon::app_bsky_graph_defs_listItemView__defs_listItemView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listItemView__defs_listItemView>),
        "app.bsky.graph.defs#listPurpose@/defs/listPurpose" => (decode_typed::<lexicon::app_bsky_graph_defs_listPurpose__defs_listPurpose>, decode_value_typed::<lexicon::app_bsky_graph_defs_listPurpose__defs_listPurpose>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listPurpose__defs_listPurpose>),
        "app.bsky.graph.defs#listView@/defs/listView" => (decode_typed::<lexicon::app_bsky_graph_defs_listView__defs_listView>, decode_value_typed::<lexicon::app_bsky_graph_defs_listView__defs_listView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listView__defs_listView>),
        "app.bsky.graph.defs#listViewBasic@/defs/listViewBasic" => (decode_typed::<lexicon::app_bsky_graph_defs_listViewBasic__defs_listViewBasic>, decode_value_typed::<lexicon::app_bsky_graph_defs_listViewBasic__defs_listViewBasic>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listViewBasic__defs_listViewBasic>),
        "app.bsky.graph.defs#listViewerState@/defs/listViewerState" => (decode_typed::<lexicon::app_bsky_graph_defs_listViewerState__defs_listViewerState>, decode_value_typed::<lexicon::app_bsky_graph_defs_listViewerState__defs_listViewerState>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_listViewerState__defs_listViewerState>),
        "app.bsky.graph.defs#notFoundActor@/defs/notFoundActor" => (decode_typed::<lexicon::app_bsky_graph_defs_notFoundActor__defs_notFoundActor>, decode_value_typed::<lexicon::app_bsky_graph_defs_notFoundActor__defs_notFoundActor>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_notFoundActor__defs_notFoundActor>),
        "app.bsky.graph.defs#relationship@/defs/relationship" => (decode_typed::<lexicon::app_bsky_graph_defs_relationship__defs_relationship>, decode_value_typed::<lexicon::app_bsky_graph_defs_relationship__defs_relationship>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_relationship__defs_relationship>),
        "app.bsky.graph.defs#starterPackView@/defs/starterPackView" => (decode_typed::<lexicon::app_bsky_graph_defs_starterPackView__defs_starterPackView>, decode_value_typed::<lexicon::app_bsky_graph_defs_starterPackView__defs_starterPackView>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_starterPackView__defs_starterPackView>),
        "app.bsky.graph.defs#starterPackViewBasic@/defs/starterPackViewBasic" => (decode_typed::<lexicon::app_bsky_graph_defs_starterPackViewBasic__defs_starterPackViewBasic>, decode_value_typed::<lexicon::app_bsky_graph_defs_starterPackViewBasic__defs_starterPackViewBasic>, decode_typed_defaults::<lexicon::app_bsky_graph_defs_starterPackViewBasic__defs_starterPackViewBasic>),
        "app.bsky.graph.follow@/defs/main" => (decode_typed::<lexicon::app_bsky_graph_follow__defs_main>, decode_value_typed::<lexicon::app_bsky_graph_follow__defs_main>, decode_typed_defaults::<lexicon::app_bsky_graph_follow__defs_main>),
        "app.bsky.graph.getBlocks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_input>),
        "app.bsky.graph.getBlocks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_output_schema>),
        "app.bsky.graph.getBlocks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getBlocks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getBlocks__defs_main_parameters>),
        "app.bsky.graph.getFollowers@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_input>),
        "app.bsky.graph.getFollowers@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_output_schema>),
        "app.bsky.graph.getFollowers@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getFollowers__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollowers__defs_main_parameters>),
        "app.bsky.graph.getFollows@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getFollows__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_input>),
        "app.bsky.graph.getFollows@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_output_schema>),
        "app.bsky.graph.getFollows@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getFollows__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getFollows__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getFollows__defs_main_parameters>),
        "app.bsky.graph.getKnownFollowers@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_input>),
        "app.bsky.graph.getKnownFollowers@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_output_schema>),
        "app.bsky.graph.getKnownFollowers@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getKnownFollowers__defs_main_parameters>),
        "app.bsky.graph.getList@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getList__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_input>),
        "app.bsky.graph.getList@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getList__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_output_schema>),
        "app.bsky.graph.getList@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getList__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getList__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getList__defs_main_parameters>),
        "app.bsky.graph.getLists@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getLists__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_input>),
        "app.bsky.graph.getLists@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getLists__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_output_schema>),
        "app.bsky.graph.getLists@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getLists__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getLists__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getLists__defs_main_parameters>),
        "app.bsky.graph.getMutes@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getMutes__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_input>),
        "app.bsky.graph.getMutes@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_output_schema>),
        "app.bsky.graph.getMutes@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getMutes__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getMutes__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getMutes__defs_main_parameters>),
        "app.bsky.graph.getRelationships@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_input>),
        "app.bsky.graph.getRelationships@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_output_schema>),
        "app.bsky.graph.getRelationships@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getRelationships__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getRelationships__defs_main_parameters>),
        "app.bsky.graph.getStarterPack@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_input>),
        "app.bsky.graph.getStarterPack@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_output_schema>),
        "app.bsky.graph.getStarterPack@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPack__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPack__defs_main_parameters>),
        "app.bsky.graph.getStarterPacks@/defs/main/input" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_input>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_input>),
        "app.bsky.graph.getStarterPacks@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_output_schema>),
        "app.bsky.graph.getStarterPacks@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_getStarterPacks__defs_main_parameters>),
        "app.bsky.graph.muteActor@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_graph_muteActor__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_input_schema>),
        "app.bsky.graph.muteActor@/defs/main/output" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_output>, decode_value_typed::<lexicon::app_bsky_graph_muteActor__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_output>),
        "app.bsky.graph.muteActor@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_muteActor__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_muteActor__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_muteActor__defs_main_parameters>),
        "app.bsky.graph.unmuteActor@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_input_schema>),
        "app.bsky.graph.unmuteActor@/defs/main/output" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_output>, decode_value_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_output>),
        "app.bsky.graph.unmuteActor@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_graph_unmuteActor__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_graph_unmuteActor__defs_main_parameters>),
        "app.bsky.labeler.defs#labelerPolicies@/defs/labelerPolicies" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerPolicies__defs_labelerPolicies>, decode_value_typed::<lexicon::app_bsky_labeler_defs_labelerPolicies__defs_labelerPolicies>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerPolicies__defs_labelerPolicies>),
        "app.bsky.labeler.defs#labelerView@/defs/labelerView" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerView__defs_labelerView>, decode_value_typed::<lexicon::app_bsky_labeler_defs_labelerView__defs_labelerView>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerView__defs_labelerView>),
        "app.bsky.labeler.defs#labelerViewDetailed@/defs/labelerViewDetailed" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerViewDetailed__defs_labelerViewDetailed>, decode_value_typed::<lexicon::app_bsky_labeler_defs_labelerViewDetailed__defs_labelerViewDetailed>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerViewDetailed__defs_labelerViewDetailed>),
        "app.bsky.labeler.defs#labelerViewerState@/defs/labelerViewerState" => (decode_typed::<lexicon::app_bsky_labeler_defs_labelerViewerState__defs_labelerViewerState>, decode_value_typed::<lexicon::app_bsky_labeler_defs_labelerViewerState__defs_labelerViewerState>, decode_typed_defaults::<lexicon::app_bsky_labeler_defs_labelerViewerState__defs_labelerViewerState>),
        "app.bsky.notification.defs#activitySubscription@/defs/activitySubscription" => (decode_typed::<lexicon::app_bsky_notification_defs_activitySubscription__defs_activitySubscription>, decode_value_typed::<lexicon::app_bsky_notification_defs_activitySubscription__defs_activitySubscription>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_activitySubscription__defs_activitySubscription>),
        "app.bsky.notification.defs#chatPreference@/defs/chatPreference" => (decode_typed::<lexicon::app_bsky_notification_defs_chatPreference__defs_chatPreference>, decode_value_typed::<lexicon::app_bsky_notification_defs_chatPreference__defs_chatPreference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_chatPreference__defs_chatPreference>),
        "app.bsky.notification.defs#filterablePreference@/defs/filterablePreference" => (decode_typed::<lexicon::app_bsky_notification_defs_filterablePreference__defs_filterablePreference>, decode_value_typed::<lexicon::app_bsky_notification_defs_filterablePreference__defs_filterablePreference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_filterablePreference__defs_filterablePreference>),
        "app.bsky.notification.defs#preference@/defs/preference" => (decode_typed::<lexicon::app_bsky_notification_defs_preference__defs_preference>, decode_value_typed::<lexicon::app_bsky_notification_defs_preference__defs_preference>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_preference__defs_preference>),
        "app.bsky.notification.defs#preferences@/defs/preferences" => (decode_typed::<lexicon::app_bsky_notification_defs_preferences__defs_preferences>, decode_value_typed::<lexicon::app_bsky_notification_defs_preferences__defs_preferences>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_preferences__defs_preferences>),
        "app.bsky.notification.defs#recordDeleted@/defs/recordDeleted" => (decode_typed::<lexicon::app_bsky_notification_defs_recordDeleted__defs_recordDeleted>, decode_value_typed::<lexicon::app_bsky_notification_defs_recordDeleted__defs_recordDeleted>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_recordDeleted__defs_recordDeleted>),
        "app.bsky.notification.defs#subjectActivitySubscription@/defs/subjectActivitySubscription" => (decode_typed::<lexicon::app_bsky_notification_defs_subjectActivitySubscription__defs_subjectActivitySubscription>, decode_value_typed::<lexicon::app_bsky_notification_defs_subjectActivitySubscription__defs_subjectActivitySubscription>, decode_typed_defaults::<lexicon::app_bsky_notification_defs_subjectActivitySubscription__defs_subjectActivitySubscription>),
        "app.bsky.notification.getUnreadCount@/defs/main/input" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_input>, decode_value_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_input>),
        "app.bsky.notification.getUnreadCount@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_output_schema>),
        "app.bsky.notification.getUnreadCount@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_getUnreadCount__defs_main_parameters>),
        "app.bsky.notification.listNotifications#notification@/defs/notification" => (decode_typed::<lexicon::app_bsky_notification_listNotifications_notification__defs_notification>, decode_value_typed::<lexicon::app_bsky_notification_listNotifications_notification__defs_notification>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications_notification__defs_notification>),
        "app.bsky.notification.listNotifications@/defs/main/input" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_input>, decode_value_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_input>),
        "app.bsky.notification.listNotifications@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_output_schema>),
        "app.bsky.notification.listNotifications@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_notification_listNotifications__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_listNotifications__defs_main_parameters>),
        "app.bsky.notification.registerPush@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_notification_registerPush__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_input_schema>),
        "app.bsky.notification.registerPush@/defs/main/output" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_output>, decode_value_typed::<lexicon::app_bsky_notification_registerPush__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_output>),
        "app.bsky.notification.registerPush@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_registerPush__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_notification_registerPush__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_registerPush__defs_main_parameters>),
        "app.bsky.notification.updateSeen@/defs/main/input/schema" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_input_schema>, decode_value_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_input_schema>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_input_schema>),
        "app.bsky.notification.updateSeen@/defs/main/output" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_output>, decode_value_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_output>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_output>),
        "app.bsky.notification.updateSeen@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_notification_updateSeen__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_notification_updateSeen__defs_main_parameters>),
        "app.bsky.richtext.facet#byteSlice@/defs/byteSlice" => (decode_typed::<lexicon::app_bsky_richtext_facet_byteSlice__defs_byteSlice>, decode_value_typed::<lexicon::app_bsky_richtext_facet_byteSlice__defs_byteSlice>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_byteSlice__defs_byteSlice>),
        "app.bsky.richtext.facet#link@/defs/link" => (decode_typed::<lexicon::app_bsky_richtext_facet_link__defs_link>, decode_value_typed::<lexicon::app_bsky_richtext_facet_link__defs_link>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_link__defs_link>),
        "app.bsky.richtext.facet#mention@/defs/mention" => (decode_typed::<lexicon::app_bsky_richtext_facet_mention__defs_mention>, decode_value_typed::<lexicon::app_bsky_richtext_facet_mention__defs_mention>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_mention__defs_mention>),
        "app.bsky.richtext.facet#tag@/defs/tag" => (decode_typed::<lexicon::app_bsky_richtext_facet_tag__defs_tag>, decode_value_typed::<lexicon::app_bsky_richtext_facet_tag__defs_tag>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet_tag__defs_tag>),
        "app.bsky.richtext.facet@/defs/main" => (decode_typed::<lexicon::app_bsky_richtext_facet__defs_main>, decode_value_typed::<lexicon::app_bsky_richtext_facet__defs_main>, decode_typed_defaults::<lexicon::app_bsky_richtext_facet__defs_main>),
        "app.bsky.video.defs#jobStatus@/defs/jobStatus" => (decode_typed::<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>, decode_value_typed::<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>, decode_typed_defaults::<lexicon::app_bsky_video_defs_jobStatus__defs_jobStatus>),
        "app.bsky.video.getJobStatus@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_input>, decode_value_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_input>),
        "app.bsky.video.getJobStatus@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_output_schema>),
        "app.bsky.video.getJobStatus@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_video_getJobStatus__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_getJobStatus__defs_main_parameters>),
        "app.bsky.video.getUploadLimits@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_input>, decode_value_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_input>),
        "app.bsky.video.getUploadLimits@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_output_schema>),
        "app.bsky.video.getUploadLimits@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_video_getUploadLimits__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_getUploadLimits__defs_main_parameters>),
        "app.bsky.video.uploadVideo@/defs/main/input" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_input>, decode_value_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_input>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_input>),
        "app.bsky.video.uploadVideo@/defs/main/output/schema" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>, decode_value_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_output_schema>),
        "app.bsky.video.uploadVideo@/defs/main/parameters" => (decode_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_parameters>, decode_value_typed::<lexicon::app_bsky_video_uploadVideo__defs_main_parameters>, decode_typed_defaults::<lexicon::app_bsky_video_uploadVideo__defs_main_parameters>),
        "com.atproto.identity.resolveHandle@/defs/main/input" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_input>, decode_value_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_input>),
        "com.atproto.identity.resolveHandle@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_output_schema>),
        "com.atproto.identity.resolveHandle@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_identity_resolveHandle__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_identity_resolveHandle__defs_main_parameters>),
        "com.atproto.label.defs#label@/defs/label" => (decode_typed::<lexicon::com_atproto_label_defs_label__defs_label>, decode_value_typed::<lexicon::com_atproto_label_defs_label__defs_label>, decode_typed_defaults::<lexicon::com_atproto_label_defs_label__defs_label>),
        "com.atproto.label.defs#labelValue@/defs/labelValue" => (decode_typed::<lexicon::com_atproto_label_defs_labelValue__defs_labelValue>, decode_value_typed::<lexicon::com_atproto_label_defs_labelValue__defs_labelValue>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValue__defs_labelValue>),
        "com.atproto.label.defs#labelValueDefinition@/defs/labelValueDefinition" => (decode_typed::<lexicon::com_atproto_label_defs_labelValueDefinition__defs_labelValueDefinition>, decode_value_typed::<lexicon::com_atproto_label_defs_labelValueDefinition__defs_labelValueDefinition>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValueDefinition__defs_labelValueDefinition>),
        "com.atproto.label.defs#labelValueDefinitionStrings@/defs/labelValueDefinitionStrings" => (decode_typed::<lexicon::com_atproto_label_defs_labelValueDefinitionStrings__defs_labelValueDefinitionStrings>, decode_value_typed::<lexicon::com_atproto_label_defs_labelValueDefinitionStrings__defs_labelValueDefinitionStrings>, decode_typed_defaults::<lexicon::com_atproto_label_defs_labelValueDefinitionStrings__defs_labelValueDefinitionStrings>),
        "com.atproto.label.defs#selfLabel@/defs/selfLabel" => (decode_typed::<lexicon::com_atproto_label_defs_selfLabel__defs_selfLabel>, decode_value_typed::<lexicon::com_atproto_label_defs_selfLabel__defs_selfLabel>, decode_typed_defaults::<lexicon::com_atproto_label_defs_selfLabel__defs_selfLabel>),
        "com.atproto.label.defs#selfLabels@/defs/selfLabels" => (decode_typed::<lexicon::com_atproto_label_defs_selfLabels__defs_selfLabels>, decode_value_typed::<lexicon::com_atproto_label_defs_selfLabels__defs_selfLabels>, decode_typed_defaults::<lexicon::com_atproto_label_defs_selfLabels__defs_selfLabels>),
        "com.atproto.moderation.defs#reasonType@/defs/reasonType" => (decode_typed::<lexicon::com_atproto_moderation_defs_reasonType__defs_reasonType>, decode_value_typed::<lexicon::com_atproto_moderation_defs_reasonType__defs_reasonType>, decode_typed_defaults::<lexicon::com_atproto_moderation_defs_reasonType__defs_reasonType>),
        "com.atproto.moderation.defs#subjectType@/defs/subjectType" => (decode_typed::<lexicon::com_atproto_moderation_defs_subjectType__defs_subjectType>, decode_value_typed::<lexicon::com_atproto_moderation_defs_subjectType__defs_subjectType>, decode_typed_defaults::<lexicon::com_atproto_moderation_defs_subjectType__defs_subjectType>),
        "com.atproto.repo.applyWrites#create@/defs/create" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_create__defs_create>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_create__defs_create>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_create__defs_create>),
        "com.atproto.repo.applyWrites#createResult@/defs/createResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_createResult__defs_createResult>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_createResult__defs_createResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_createResult__defs_createResult>),
        "com.atproto.repo.applyWrites#delete@/defs/delete" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_delete__defs_delete>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_delete__defs_delete>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_delete__defs_delete>),
        "com.atproto.repo.applyWrites#deleteResult@/defs/deleteResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_deleteResult__defs_deleteResult>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_deleteResult__defs_deleteResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_deleteResult__defs_deleteResult>),
        "com.atproto.repo.applyWrites#update@/defs/update" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_update__defs_update>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_update__defs_update>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_update__defs_update>),
        "com.atproto.repo.applyWrites#updateResult@/defs/updateResult" => (decode_typed::<lexicon::com_atproto_repo_applyWrites_updateResult__defs_updateResult>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites_updateResult__defs_updateResult>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites_updateResult__defs_updateResult>),
        "com.atproto.repo.applyWrites@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_input_schema>),
        "com.atproto.repo.applyWrites@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_output_schema>),
        "com.atproto.repo.applyWrites@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_applyWrites__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_applyWrites__defs_main_parameters>),
        "com.atproto.repo.createRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_repo_createRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_input_schema>),
        "com.atproto.repo.createRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_output_schema>),
        "com.atproto.repo.createRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_createRecord__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_createRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_createRecord__defs_main_parameters>),
        "com.atproto.repo.defs#commitMeta@/defs/commitMeta" => (decode_typed::<lexicon::com_atproto_repo_defs_commitMeta__defs_commitMeta>, decode_value_typed::<lexicon::com_atproto_repo_defs_commitMeta__defs_commitMeta>, decode_typed_defaults::<lexicon::com_atproto_repo_defs_commitMeta__defs_commitMeta>),
        "com.atproto.repo.deleteRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema>),
        "com.atproto.repo.deleteRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_output_schema>),
        "com.atproto.repo.deleteRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_deleteRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_deleteRecord__defs_main_parameters>),
        "com.atproto.repo.describeRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_input>, decode_value_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_input>),
        "com.atproto.repo.describeRepo@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_output_schema>),
        "com.atproto.repo.describeRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_describeRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_describeRepo__defs_main_parameters>),
        "com.atproto.repo.getRecord@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_input>, decode_value_typed::<lexicon::com_atproto_repo_getRecord__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_input>),
        "com.atproto.repo.getRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_output_schema>),
        "com.atproto.repo.getRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_getRecord__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_getRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_getRecord__defs_main_parameters>),
        "com.atproto.repo.importRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_input>, decode_value_typed::<lexicon::com_atproto_repo_importRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_input>),
        "com.atproto.repo.importRepo@/defs/main/output" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_output>, decode_value_typed::<lexicon::com_atproto_repo_importRepo__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_output>),
        "com.atproto.repo.importRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_importRepo__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_importRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_importRepo__defs_main_parameters>),
        "com.atproto.repo.listRecords#record@/defs/record" => (decode_typed::<lexicon::com_atproto_repo_listRecords_record__defs_record>, decode_value_typed::<lexicon::com_atproto_repo_listRecords_record__defs_record>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords_record__defs_record>),
        "com.atproto.repo.listRecords@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_input>, decode_value_typed::<lexicon::com_atproto_repo_listRecords__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_input>),
        "com.atproto.repo.listRecords@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_output_schema>),
        "com.atproto.repo.listRecords@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_listRecords__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_listRecords__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_listRecords__defs_main_parameters>),
        "com.atproto.repo.putRecord@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_repo_putRecord__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_input_schema>),
        "com.atproto.repo.putRecord@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_output_schema>),
        "com.atproto.repo.putRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_putRecord__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_putRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_putRecord__defs_main_parameters>),
        "com.atproto.repo.strongRef@/defs/main" => (decode_typed::<lexicon::com_atproto_repo_strongRef__defs_main>, decode_value_typed::<lexicon::com_atproto_repo_strongRef__defs_main>, decode_typed_defaults::<lexicon::com_atproto_repo_strongRef__defs_main>),
        "com.atproto.repo.uploadBlob@/defs/main/input" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_input>, decode_value_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_input>),
        "com.atproto.repo.uploadBlob@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_output_schema>),
        "com.atproto.repo.uploadBlob@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_repo_uploadBlob__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_repo_uploadBlob__defs_main_parameters>),
        "com.atproto.server.createAccount@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_server_createAccount__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_input_schema>),
        "com.atproto.server.createAccount@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_createAccount__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_output_schema>),
        "com.atproto.server.createAccount@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_createAccount__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_createAccount__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_createAccount__defs_main_parameters>),
        "com.atproto.server.createSession@/defs/main/input/schema" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_input_schema>, decode_value_typed::<lexicon::com_atproto_server_createSession__defs_main_input_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_input_schema>),
        "com.atproto.server.createSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_createSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_output_schema>),
        "com.atproto.server.createSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_createSession__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_createSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_createSession__defs_main_parameters>),
        "com.atproto.server.deleteSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_input>, decode_value_typed::<lexicon::com_atproto_server_deleteSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_input>),
        "com.atproto.server.deleteSession@/defs/main/output" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_output>, decode_value_typed::<lexicon::com_atproto_server_deleteSession__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_output>),
        "com.atproto.server.deleteSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_deleteSession__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_deleteSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_deleteSession__defs_main_parameters>),
        "com.atproto.server.describeServer#contact@/defs/contact" => (decode_typed::<lexicon::com_atproto_server_describeServer_contact__defs_contact>, decode_value_typed::<lexicon::com_atproto_server_describeServer_contact__defs_contact>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer_contact__defs_contact>),
        "com.atproto.server.describeServer#links@/defs/links" => (decode_typed::<lexicon::com_atproto_server_describeServer_links__defs_links>, decode_value_typed::<lexicon::com_atproto_server_describeServer_links__defs_links>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer_links__defs_links>),
        "com.atproto.server.describeServer@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_input>, decode_value_typed::<lexicon::com_atproto_server_describeServer__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_input>),
        "com.atproto.server.describeServer@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_describeServer__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_output_schema>),
        "com.atproto.server.describeServer@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_describeServer__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_describeServer__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_describeServer__defs_main_parameters>),
        "com.atproto.server.getServiceAuth@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_input>, decode_value_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_input>),
        "com.atproto.server.getServiceAuth@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_output_schema>),
        "com.atproto.server.getServiceAuth@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_getServiceAuth__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_getServiceAuth__defs_main_parameters>),
        "com.atproto.server.getSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_input>, decode_value_typed::<lexicon::com_atproto_server_getSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_input>),
        "com.atproto.server.getSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_getSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_output_schema>),
        "com.atproto.server.getSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_getSession__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_getSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_getSession__defs_main_parameters>),
        "com.atproto.server.refreshSession@/defs/main/input" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_input>, decode_value_typed::<lexicon::com_atproto_server_refreshSession__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_input>),
        "com.atproto.server.refreshSession@/defs/main/output/schema" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>, decode_value_typed::<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_output_schema>),
        "com.atproto.server.refreshSession@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_server_refreshSession__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_server_refreshSession__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_server_refreshSession__defs_main_parameters>),
        "com.atproto.sync.getBlob@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_input>, decode_value_typed::<lexicon::com_atproto_sync_getBlob__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_input>),
        "com.atproto.sync.getBlob@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_output>, decode_value_typed::<lexicon::com_atproto_sync_getBlob__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_output>),
        "com.atproto.sync.getBlob@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getBlob__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_sync_getBlob__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getBlob__defs_main_parameters>),
        "com.atproto.sync.getRecord@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_input>, decode_value_typed::<lexicon::com_atproto_sync_getRecord__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_input>),
        "com.atproto.sync.getRecord@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_output>, decode_value_typed::<lexicon::com_atproto_sync_getRecord__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_output>),
        "com.atproto.sync.getRecord@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getRecord__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_sync_getRecord__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getRecord__defs_main_parameters>),
        "com.atproto.sync.getRepo@/defs/main/input" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_input>, decode_value_typed::<lexicon::com_atproto_sync_getRepo__defs_main_input>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_input>),
        "com.atproto.sync.getRepo@/defs/main/output" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_output>, decode_value_typed::<lexicon::com_atproto_sync_getRepo__defs_main_output>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_output>),
        "com.atproto.sync.getRepo@/defs/main/parameters" => (decode_typed::<lexicon::com_atproto_sync_getRepo__defs_main_parameters>, decode_value_typed::<lexicon::com_atproto_sync_getRepo__defs_main_parameters>, decode_typed_defaults::<lexicon::com_atproto_sync_getRepo__defs_main_parameters>),
        "com.atproto.sync.subscribeRepos#account@/defs/account" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_account__defs_account>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_account__defs_account>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_account__defs_account>),
        "com.atproto.sync.subscribeRepos#commit@/defs/commit" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_commit__defs_commit>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_commit__defs_commit>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_commit__defs_commit>),
        "com.atproto.sync.subscribeRepos#identity@/defs/identity" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_identity__defs_identity>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_identity__defs_identity>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_identity__defs_identity>),
        "com.atproto.sync.subscribeRepos#info@/defs/info" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_info__defs_info>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_info__defs_info>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_info__defs_info>),
        "com.atproto.sync.subscribeRepos#repoOp@/defs/repoOp" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_repoOp__defs_repoOp>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_repoOp__defs_repoOp>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_repoOp__defs_repoOp>),
        "com.atproto.sync.subscribeRepos#sync@/defs/sync" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos_sync__defs_sync>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos_sync__defs_sync>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos_sync__defs_sync>),
        "com.atproto.sync.subscribeRepos@/defs/main/message/schema" => (decode_typed::<lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema>, decode_value_typed::<lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema>, decode_typed_defaults::<lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema>),
        "neco.atproto.xrpc#errorBody@/defs/errorBody" => (decode_typed::<lexicon::neco_atproto_xrpc_errorBody__defs_errorBody>, decode_value_typed::<lexicon::neco_atproto_xrpc_errorBody__defs_errorBody>, decode_typed_defaults::<lexicon::neco_atproto_xrpc_errorBody__defs_errorBody>),
        _ => (decode_graph_json, decode_value_graph_json, decode_graph_json_defaults),
    };
    Ok(CodecLookup::Codec(Codec { type_id: descriptor.type_id, descriptor, decode, decode_value, decode_with_defaults }))
}
pub fn initialize() -> Result<Context, AdapterLoadFailure> {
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
