use crate::{
    external::{
        self, exact_json, failure, origin, origins, sources, AuthBasis, ExternalDeclarations,
    },
    identity::child_pointer,
    permission::{interpret_permission, IncludeContext, PermissionInterpretation},
    Condition, DefinitionKind, ExactJson, ParsedDefinition, Result, SemanticStatus, Translation,
};
use necoherence::{
    semantic_types::{Origin, SourceIdentity},
    type_signatures::*,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AtSemanticStatus {
    Accepted,
    Pending,
}
impl From<SemanticStatus> for AtSemanticStatus {
    fn from(status: SemanticStatus) -> Self {
        match status {
            SemanticStatus::Accepted => Self::Accepted,
            SemanticStatus::Pending => Self::Pending,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtUnsupportedAttribute {
    pub target: String,
    pub key: String,
    pub pointer: String,
    #[serde(with = "exact_json")]
    pub value: ExactJson,
    pub owner: String,
    #[serde(with = "origin")]
    pub evidence: Origin,
    pub status: AtSemanticStatus,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtSemanticIssue {
    pub target: String,
    pub path: String,
    pub condition: Condition,
    pub owner: String,
    #[serde(with = "origins")]
    pub evidence: Vec<Origin>,
    pub status: AtSemanticStatus,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtDefinition {
    pub identity: DefinitionId,
    pub kind: String,
    pub group: GroupId,
    #[serde(with = "origin")]
    pub source: Origin,
    pub semantic_status: AtSemanticStatus,
    pub unsupported_attributes: Vec<AtUnsupportedAttribute>,
    pub issues: Vec<AtSemanticIssue>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtValue {
    pub identity: DefinitionId,
    pub type_id: TypeId,
    pub kind: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtRecord {
    pub identity: DefinitionId,
    pub type_id: TypeId,
    pub key_rule: String,
    pub wire_tag: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtToken {
    pub identity: DefinitionId,
    pub wire_symbol: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtBody {
    pub type_id: TypeId,
    pub encoding: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtDeclaredError {
    pub name: String,
    pub outcome_id: String,
    pub type_id: TypeId,
    #[serde(with = "origin")]
    pub source: Origin,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationKind {
    Query,
    Procedure,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AtEffectClass {
    HttpRequestResponse,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtOperation {
    pub identity: DefinitionId,
    pub kind: OperationKind,
    pub effect_class: AtEffectClass,
    pub method: String,
    pub path: String,
    pub params: TypeId,
    pub input: AtBody,
    pub output: AtBody,
    pub declared_errors: Vec<AtDeclaredError>,
    #[serde(with = "origin")]
    pub source: Origin,
    pub auth_basis: AuthBasis,
    pub external_outcomes: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtSubscription {
    pub identity: DefinitionId,
    pub method: String,
    pub path: String,
    pub params: TypeId,
    pub message: AtBody,
    pub declared_errors: Vec<AtDeclaredError>,
    #[serde(with = "origin")]
    pub source: Origin,
    pub auth_basis: AuthBasis,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtPermissionSet {
    pub identity: DefinitionId,
    pub marker_type: TypeId,
    pub permissions: Vec<PermissionInterpretation>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtConstraint {
    pub type_id: TypeId,
    pub pointer: String,
    pub condition: String,
    pub owner: String,
    #[serde(with = "origin")]
    pub source: Origin,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtAdapterLibrary {
    pub schema: String,
    pub identity: String,
    pub revision: String,
    #[serde(with = "sources")]
    pub sources: Vec<SourceIdentity>,
    pub definitions: Vec<AtDefinition>,
    pub values: Vec<AtValue>,
    pub records: Vec<AtRecord>,
    pub tokens: Vec<AtToken>,
    pub operations: Vec<AtOperation>,
    pub subscriptions: Vec<AtSubscription>,
    pub permission_sets: Vec<AtPermissionSet>,
    pub unsupported_attributes: Vec<AtUnsupportedAttribute>,
    pub semantic_issues: Vec<AtSemanticIssue>,
    pub constraints: Vec<AtConstraint>,
    pub external: ExternalDeclarations,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterInputs {
    pub error_body: Option<TypeId>,
    pub auth_basis: BTreeMap<DefinitionId, AuthBasis>,
    pub external: ExternalDeclarations,
    pub constraints: Vec<AtConstraint>,
}

pub fn assemble_adapter(
    translation: Translation,
    inputs: AdapterInputs,
) -> Result<(TypeSignatureLibrary, AtAdapterLibrary)> {
    let mut library = translation.library;
    if let Some(error_body) = &inputs.error_body {
        require_type(&library, error_body)?;
    }
    for source in &inputs.external.sources {
        if !library.sources.contains(source) {
            library.sources.push(source.clone());
        }
    }
    for basis in inputs.auth_basis.values() {
        for origin in &basis.origins {
            if !library.sources.contains(&origin.source) {
                library.sources.push(origin.source.clone());
            }
        }
    }
    for issue in &translation.issues {
        for origin in &issue.evidence {
            if !library.sources.contains(&origin.source) {
                if !library.profile.source_refs.contains(&origin.source) {
                    return Err(failure(
                        &issue.path,
                        Condition::SourceIdentity,
                        "issue specification is unresolved in the input sources and profile",
                    ));
                }
                library.sources.push(origin.source.clone());
            }
        }
    }
    let mut adapter = AtAdapterLibrary {
        schema: "atproto-adapter-library@1".into(),
        identity: library.identity.clone(),
        revision: library.revision.clone(),
        sources: library.sources.clone(),
        definitions: vec![],
        values: vec![],
        records: vec![],
        tokens: vec![],
        operations: vec![],
        subscriptions: vec![],
        permission_sets: vec![],
        unsupported_attributes: translation.pending.iter().map(attribute).collect(),
        semantic_issues: translation.issues.iter().map(issue).collect(),
        constraints: inputs.constraints,
        external: inputs.external,
    };
    for definition in &translation.parsed_definitions {
        let types = translation
            .definition_types
            .iter()
            .find(|b| b.definition == definition.id)
            .ok_or_else(|| {
                failure(
                    &definition.id,
                    Condition::UnresolvedReference,
                    "missing definition type bindings",
                )
            })?;
        let source = definition_origin(definition);
        let kind = definition
            .schema
            .get("type")
            .and_then(ExactJson::text)
            .ok_or_else(|| {
                failure(
                    &definition.pointer,
                    Condition::MissingAttribute,
                    "definition requires kind",
                )
            })?
            .to_owned();
        let group = definition
            .id
            .split('#')
            .next()
            .unwrap_or(&definition.id)
            .to_owned();
        adapter.definitions.push(AtDefinition {
            identity: definition.id.clone(),
            kind: kind.clone(),
            group,
            source: source.clone(),
            semantic_status: definition.semantic_status.into(),
            unsupported_attributes: definition
                .unknown_attributes
                .iter()
                .map(attribute)
                .collect(),
            issues: definition.issues.iter().map(issue).collect(),
        });
        let root = || {
            types.root.clone().ok_or_else(|| {
                failure(
                    &definition.id,
                    Condition::UnresolvedReference,
                    "definition requires primary type",
                )
            })
        };
        match definition.kind {
            DefinitionKind::Token => adapter.tokens.push(AtToken {
                identity: definition.id.clone(),
                wire_symbol: definition.id.clone(),
            }),
            DefinitionKind::Record => {
                let type_id = root()?;
                let node = library
                    .nodes
                    .iter()
                    .find(|n| n.id == type_id)
                    .ok_or_else(|| {
                        failure(
                            &type_id,
                            Condition::UnresolvedReference,
                            "record type missing",
                        )
                    })?;
                if !matches!(&node.shape, Shape::Product(_)) {
                    return Err(failure(
                        &type_id,
                        Condition::TypeContext,
                        "record requires Product shape",
                    ));
                }
                adapter.records.push(AtRecord {
                    identity: definition.id.clone(),
                    type_id,
                    key_rule: crate::document::text(
                        &definition.schema,
                        "key",
                        &definition.pointer,
                    )?
                    .into(),
                    wire_tag: definition.id.trim_end_matches("#main").into(),
                });
            }
            DefinitionKind::PermissionSet => {
                let permissions = definition
                    .schema
                    .get("permissions")
                    .and_then(ExactJson::array)
                    .ok_or_else(|| {
                        failure(
                            &definition.pointer,
                            Condition::MissingAttribute,
                            "permission-set requires permissions",
                        )
                    })?;
                adapter.permission_sets.push(AtPermissionSet {
                    identity: definition.id.clone(),
                    marker_type: root()?,
                    permissions: permissions
                        .iter()
                        .map(|p| {
                            interpret_permission(p, &IncludeContext::Unavailable, &library.profile)
                        })
                        .collect(),
                });
            }
            DefinitionKind::Query | DefinitionKind::Procedure | DefinitionKind::Subscription => {
                let params = types.parameters.clone().ok_or_else(|| {
                    failure(
                        &definition.id,
                        Condition::UnresolvedReference,
                        "missing params type",
                    )
                })?;
                let auth = inputs
                    .auth_basis
                    .get(&definition.id)
                    .cloned()
                    .ok_or_else(|| {
                        failure(
                            &definition.id,
                            Condition::MissingAttribute,
                            "operation requires an authentication declaration",
                        )
                    })?;
                let declared_errors = errors(definition, inputs.error_body.as_deref())?;
                if definition.kind == DefinitionKind::Subscription {
                    adapter.subscriptions.push(AtSubscription {
                        identity: definition.id.clone(),
                        method: "GET".into(),
                        path: format!("/xrpc/{}", definition.id),
                        params,
                        message: body(definition, "message", &types.message)?,
                        declared_errors,
                        source,
                        auth_basis: auth,
                    });
                } else {
                    let primary = library
                        .definitions
                        .iter_mut()
                        .find(|d| d.id == definition.id)
                        .ok_or_else(|| {
                            failure(
                                &definition.id,
                                Condition::UnresolvedReference,
                                "missing operation",
                            )
                        })?;
                    let SignatureDefinitionShape::Operation(operation) = &mut primary.shape else {
                        return Err(failure(
                            &definition.id,
                            Condition::TypeContext,
                            "finite operation requires Operation shape",
                        ));
                    };
                    for error in &declared_errors {
                        let outcome = operation
                            .outcomes
                            .iter_mut()
                            .find(|o| o.id == error.outcome_id)
                            .ok_or_else(|| {
                                failure(
                                    &error.outcome_id,
                                    Condition::UnresolvedReference,
                                    "missing declared error outcome",
                                )
                            })?;
                        outcome.value_ports = vec![external::failure_port(&error.type_id)];
                    }
                    let kind = if definition.kind == DefinitionKind::Query {
                        OperationKind::Query
                    } else {
                        OperationKind::Procedure
                    };
                    adapter.operations.push(AtOperation {
                        identity: definition.id.clone(),
                        kind,
                        effect_class: AtEffectClass::HttpRequestResponse,
                        method: if kind == OperationKind::Query {
                            "GET"
                        } else {
                            "POST"
                        }
                        .into(),
                        path: format!("/xrpc/{}", definition.id),
                        params,
                        input: body(definition, "input", &types.input)?,
                        output: body(definition, "output", &types.output)?,
                        declared_errors,
                        source,
                        auth_basis: auth,
                        external_outcomes: vec![],
                    });
                }
            }
            _ => adapter.values.push(AtValue {
                identity: definition.id.clone(),
                type_id: root()?,
                kind,
            }),
        }
    }
    library = external::apply_external_conditions(&library, &adapter.external, &inputs.auth_basis)?;
    for operation in &mut adapter.operations {
        if let Some(DefinitionInput {
            shape: SignatureDefinitionShape::Operation(contract),
            ..
        }) = library
            .definitions
            .iter()
            .find(|d| d.id == operation.identity)
        {
            operation.external_outcomes = contract
                .outcomes
                .iter()
                .filter(|o| matches!(o.cause, OutcomeCause::ExternalCondition { .. }))
                .map(|o| o.id.clone())
                .collect();
        }
    }
    library.sources.sort_by(source_order);
    adapter.sources = library.sources.clone();
    adapter.canonicalize();
    adapter.validate(&library)?;
    Ok((library, adapter))
}
pub fn load_product_constraints(
    bytes: &[u8],
    library: &TypeSignatureLibrary,
) -> Result<Vec<AtConstraint>> {
    let manifest = crate::parse_json(bytes)?;
    if manifest.get("schema").and_then(ExactJson::text) != Some("lexicon-product-declarations@1") {
        return Err(failure(
            "/schema",
            Condition::AttributeType,
            "unsupported product declaration schema",
        ));
    }
    let files = manifest
        .get("files")
        .and_then(ExactJson::array)
        .ok_or_else(|| {
            failure(
                "/files",
                Condition::MissingAttribute,
                "product manifest requires files",
            )
        })?;
    let mut constraints = Vec::new();
    for file in files {
        let Some(values) = file.get("at_constraints").and_then(ExactJson::array) else {
            continue;
        };
        let provenance = file.get("provenance").ok_or_else(|| {
            failure(
                "/files/provenance",
                Condition::MissingAttribute,
                "product constraint requires specification provenance",
            )
        })?;
        let text = |value: &ExactJson, key: &str| -> Result<String> {
            value
                .get(key)
                .and_then(ExactJson::text)
                .map(str::to_owned)
                .ok_or_else(|| {
                    failure(
                        key,
                        Condition::MissingAttribute,
                        "product constraint requires a string",
                    )
                })
        };
        let repository = text(provenance, "repository")?;
        let revision = text(provenance, "revision")?;
        let path = text(provenance, "path")?;
        let source = library
            .sources
            .iter()
            .find(|s| s.repository == repository && s.revision == revision && s.path == path)
            .ok_or_else(|| {
                failure(
                    "/files/provenance",
                    Condition::SourceIdentity,
                    "product constraint specification source is unresolved",
                )
            })?;
        let document = text(file, "document_id")?;
        for value in values {
            let pointer = text(value, "pointer")?;
            let definition_name = pointer
                .strip_prefix("/defs/")
                .and_then(|s| s.split('/').next())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    failure(
                        &pointer,
                        Condition::InvalidIdentity,
                        "constraint pointer requires a definition",
                    )
                })?;
            let identity = crate::identity::definition_id(&document, definition_name);
            let type_id = crate::identity::type_id(&identity, &pointer);
            require_type(library, &type_id)?;
            let Some([first_line, second_line]) =
                value.get("source_lines").and_then(ExactJson::array)
            else {
                return Err(failure(
                    "/source_lines",
                    Condition::AttributeType,
                    "constraint requires start/end lines",
                ));
            };
            let line = |value: &ExactJson| {
                value.integer().map(ToString::to_string).ok_or_else(|| {
                    failure(
                        "/source_lines",
                        Condition::AttributeType,
                        "line must be an integer",
                    )
                })
            };
            let origin = Origin {
                source: source.clone(),
                locator: vec![
                    "section".into(),
                    "Error Responses".into(),
                    "lines".into(),
                    line(first_line)?,
                    line(second_line)?,
                ],
            };
            external::validate_origin(&origin, &library.sources, true)?;
            constraints.push(AtConstraint {
                type_id,
                pointer,
                condition: text(value, "condition")?,
                owner: text(value, "owner")?,
                source: origin,
            });
        }
    }
    constraints.sort_by(|a, b| (&a.type_id, &a.pointer).cmp(&(&b.type_id, &b.pointer)));
    Ok(constraints)
}
fn source_order(a: &SourceIdentity, b: &SourceIdentity) -> std::cmp::Ordering {
    (&a.repository, &a.revision, &a.path, &a.content_digest).cmp(&(
        &b.repository,
        &b.revision,
        &b.path,
        &b.content_digest,
    ))
}
fn definition_origin(definition: &ParsedDefinition) -> Origin {
    Origin {
        source: definition.source.clone(),
        locator: vec![definition.pointer.clone()],
    }
}
fn body(definition: &ParsedDefinition, key: &str, type_id: &Option<TypeId>) -> Result<AtBody> {
    Ok(AtBody {
        type_id: type_id.clone().ok_or_else(|| {
            failure(
                &definition.id,
                Condition::UnresolvedReference,
                format!("missing {key} type"),
            )
        })?,
        encoding: definition
            .schema
            .get(key)
            .and_then(|v| v.get("encoding"))
            .and_then(ExactJson::text)
            .map(str::to_owned),
    })
}
fn errors(definition: &ParsedDefinition, error_type: Option<&str>) -> Result<Vec<AtDeclaredError>> {
    let mut result = Vec::new();
    if let Some(errors) = definition.schema.get("errors").and_then(ExactJson::array) {
        for (index, error) in errors.iter().enumerate() {
            let name = error.get("name").and_then(ExactJson::text).ok_or_else(|| {
                failure(
                    &definition.pointer,
                    Condition::MissingAttribute,
                    "declared error requires name",
                )
            })?;
            let type_id = error_type.ok_or_else(|| {
                failure(
                    &definition.id,
                    Condition::MissingAttribute,
                    "declared error requires an explicit error body TypeId",
                )
            })?;
            result.push(AtDeclaredError {
                name: name.into(),
                outcome_id: format!("error:{name}"),
                type_id: type_id.into(),
                source: Origin {
                    source: definition.source.clone(),
                    locator: vec![child_pointer(
                        &child_pointer(&definition.pointer, "errors"),
                        &index.to_string(),
                    )],
                },
            });
        }
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}
fn attribute(value: &crate::UnsupportedAttribute) -> AtUnsupportedAttribute {
    AtUnsupportedAttribute {
        target: value.target.clone(),
        key: value.key.clone(),
        pointer: value.pointer.clone(),
        value: value.value.clone(),
        owner: value.owner.clone(),
        evidence: value.evidence.clone(),
        status: AtSemanticStatus::Pending,
    }
}
fn issue(value: &crate::SemanticIssue) -> AtSemanticIssue {
    AtSemanticIssue {
        target: value.target.clone(),
        path: value.path.clone(),
        condition: value.condition,
        owner: value.owner.clone(),
        evidence: value.evidence.clone(),
        status: value.status.into(),
    }
}
fn require_type(library: &TypeSignatureLibrary, type_id: &str) -> Result<()> {
    if library.nodes.iter().any(|n| n.id == type_id) {
        Ok(())
    } else {
        Err(failure(
            type_id,
            Condition::UnresolvedReference,
            "TypeId is unresolved",
        ))
    }
}
fn kind_matches_shape(kind: DefinitionKind, shape: &Shape) -> bool {
    use DefinitionKind as K;
    matches!(
        (kind, shape),
        (K::Boolean, Shape::Boolean(_))
            | (K::Integer, Shape::Integer(_))
            | (K::String, Shape::String(_))
            | (K::Bytes, Shape::Bytes(_))
            | (K::CidLink, Shape::String(_))
            | (K::Blob, Shape::Sealed { .. })
            | (K::Object | K::Params, Shape::Product(_))
            | (K::Array, Shape::Array(_))
            | (K::Ref, Shape::Alias { .. })
            | (K::Union, Shape::TaggedUnion(_))
            | (K::Record, Shape::Product(_))
            | (K::Unknown, Shape::Unknown(_))
            | (K::PermissionSet, Shape::Unit)
    )
}

impl AtAdapterLibrary {
    fn canonicalize(&mut self) {
        self.sources.sort_by(source_order);
        self.definitions.sort_by(|a, b| a.identity.cmp(&b.identity));
        self.values.sort_by(|a, b| a.identity.cmp(&b.identity));
        self.records.sort_by(|a, b| a.identity.cmp(&b.identity));
        self.tokens.sort_by(|a, b| a.identity.cmp(&b.identity));
        self.operations.sort_by(|a, b| a.identity.cmp(&b.identity));
        self.subscriptions
            .sort_by(|a, b| a.identity.cmp(&b.identity));
        self.permission_sets
            .sort_by(|a, b| a.identity.cmp(&b.identity));
        self.unsupported_attributes
            .sort_by(|a, b| (&a.target, &a.pointer).cmp(&(&b.target, &b.pointer)));
        self.semantic_issues
            .sort_by(|a, b| (&a.target, &a.path).cmp(&(&b.target, &b.path)));
        self.constraints.sort_by(|a, b| {
            (&a.type_id, &a.pointer, &a.condition).cmp(&(&b.type_id, &b.pointer, &b.condition))
        });
        self.external.sources.sort_by(source_order);
        self.external.conditions.sort_by(|a, b| a.id.cmp(&b.id));
        self.external
            .bindings
            .sort_by(|a, b| (&a.operation, &a.condition_id).cmp(&(&b.operation, &b.condition_id)));
        for operation in &mut self.operations {
            operation
                .declared_errors
                .sort_by(|a, b| a.name.cmp(&b.name));
            operation.external_outcomes.sort();
        }
        for subscription in &mut self.subscriptions {
            subscription
                .declared_errors
                .sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
    pub fn encode(&self, library: &TypeSignatureLibrary) -> Result<Vec<u8>> {
        self.validate(library)?;
        let mut normalized = self.clone();
        normalized.canonicalize();
        serde_json::to_vec_pretty(&normalized).map_err(|e| {
            failure("/adapter", Condition::AttributeType, e.to_string()).with_source(e)
        })
    }
    pub fn decode(bytes: &[u8], library: &TypeSignatureLibrary) -> Result<Self> {
        crate::parse_json(bytes)?;
        let mut adapter: Self = serde_json::from_slice(bytes).map_err(|e| {
            failure("/adapter", Condition::AttributeType, e.to_string()).with_source(e)
        })?;
        adapter.validate(library)?;
        adapter.canonicalize();
        Ok(adapter)
    }
    pub fn validate(&self, library: &TypeSignatureLibrary) -> Result<()> {
        if self.schema != "atproto-adapter-library@1"
            || self.identity != library.identity
            || self.revision != library.revision
        {
            return Err(failure(
                "/adapter",
                Condition::InvalidIdentity,
                "adapter schema, identity and revision must match signatures",
            ));
        }
        if self.sources.len() != library.sources.len()
            || self.sources.iter().any(|s| !library.sources.contains(s))
        {
            return Err(failure(
                "/sources",
                Condition::SourceIdentity,
                "adapter sources must match signature sources",
            ));
        }
        let mut source_ids = BTreeSet::new();
        for source in &self.sources {
            if !source_ids.insert((&source.repository, &source.revision, &source.path)) {
                return Err(failure(
                    "/sources",
                    Condition::DuplicateSource,
                    "duplicate source identity",
                ));
            }
        }
        let mut ids = BTreeSet::new();
        for definition in &self.definitions {
            if !ids.insert(&definition.identity) {
                return Err(failure(
                    &definition.identity,
                    Condition::DuplicateName,
                    "duplicate adapter definition",
                ));
            }
            let primary = library
                .definitions
                .iter()
                .find(|d| d.id == definition.identity)
                .ok_or_else(|| {
                    failure(
                        &definition.identity,
                        Condition::UnresolvedReference,
                        "DefinitionId is unresolved",
                    )
                })?;
            external::validate_provenance_origin(&definition.source, &self.sources)?;
            if !library
                .groups
                .iter()
                .any(|g| g.id == definition.group && g.members.contains(&definition.identity))
            {
                return Err(failure(
                    &definition.identity,
                    Condition::UnresolvedReference,
                    "definition group membership is unresolved",
                ));
            }
            if !library.provenance.iter().any(|p| {
                p.target == AnnotationTarget::Definition(definition.identity.clone())
                    && p.origins.contains(&definition.source)
            }) {
                return Err(failure(
                    &definition.identity,
                    Condition::SourceIdentity,
                    "definition origin differs from signature provenance",
                ));
            }
            let kind = DefinitionKind::parse(&definition.kind).ok_or_else(|| {
                failure(
                    &definition.identity,
                    Condition::UnknownType,
                    "invalid AT definition kind",
                )
            })?;
            let valid = match (&primary.shape, kind) {
                (SignatureDefinitionShape::Symbol(_), DefinitionKind::Token)
                | (
                    SignatureDefinitionShape::Operation(_),
                    DefinitionKind::Query | DefinitionKind::Procedure,
                )
                | (SignatureDefinitionShape::Message(_), DefinitionKind::Subscription) => true,
                (SignatureDefinitionShape::Value(type_id), kind) => library
                    .nodes
                    .iter()
                    .any(|node| node.id == *type_id && kind_matches_shape(kind, &node.shape)),
                _ => false,
            };
            if !valid {
                return Err(failure(
                    &definition.identity,
                    Condition::TypeContext,
                    "Lexicon kind disagrees with primary signature definition",
                ));
            }
            if definition.semantic_status == AtSemanticStatus::Accepted
                && (!definition.unsupported_attributes.is_empty() || !definition.issues.is_empty())
            {
                return Err(failure(
                    &definition.identity,
                    Condition::TypeContext,
                    "definition with pending evidence requires pending semantic status",
                ));
            }
            for attr in &definition.unsupported_attributes {
                self.validate_attribute(attr, library)?;
                if !self.unsupported_attributes.contains(attr) {
                    return Err(failure(
                        &attr.pointer,
                        Condition::UnresolvedReference,
                        "definition attribute is absent from library evidence",
                    ));
                }
            }
            for issue in &definition.issues {
                self.validate_issue(issue, library)?;
                if !self.semantic_issues.contains(issue) {
                    return Err(failure(
                        &issue.path,
                        Condition::UnresolvedReference,
                        "definition issue is absent from library evidence",
                    ));
                }
            }
        }
        if ids.len() != library.definitions.len() {
            return Err(failure(
                "/definitions",
                Condition::UnresolvedReference,
                "every primary definition requires one AT definition",
            ));
        }
        let mut typed = BTreeSet::new();
        let mut check = |identity: &str, kind: &str, type_id: Option<&str>| -> Result<()> {
            if !typed.insert(identity.to_owned()) {
                return Err(failure(
                    identity,
                    Condition::DuplicateName,
                    "duplicate typed AT declaration",
                ));
            }
            let definition = self
                .definitions
                .iter()
                .find(|d| d.identity == identity)
                .ok_or_else(|| {
                    failure(
                        identity,
                        Condition::UnresolvedReference,
                        "typed declaration has no definition",
                    )
                })?;
            if definition.kind != kind {
                return Err(failure(
                    identity,
                    Condition::TypeContext,
                    "typed declaration kind mismatch",
                ));
            }
            if let Some(type_id) = type_id {
                require_type(library, type_id)?;
                let primary = library
                    .definitions
                    .iter()
                    .find(|d| d.id == identity)
                    .ok_or_else(|| {
                        failure(
                            identity,
                            Condition::UnresolvedReference,
                            "missing primary definition",
                        )
                    })?;
                if !matches!(&primary.shape,SignatureDefinitionShape::Value(t) if t == type_id) {
                    return Err(failure(
                        identity,
                        Condition::TypeContext,
                        "value declaration TypeId differs from primary definition",
                    ));
                }
            }
            Ok(())
        };
        for value in &self.values {
            if matches!(
                value.kind.as_str(),
                "record" | "token" | "permission-set" | "query" | "procedure" | "subscription"
            ) {
                return Err(failure(
                    &value.identity,
                    Condition::TypeContext,
                    "non-value kind in values",
                ));
            }
            check(&value.identity, &value.kind, Some(&value.type_id))?;
        }
        for record in &self.records {
            check(&record.identity, "record", Some(&record.type_id))?;
            let product = library
                .nodes
                .iter()
                .find(|n| n.id == record.type_id)
                .and_then(|n| match &n.shape {
                    Shape::Product(p) => Some(p),
                    _ => None,
                });
            let tag = product
                .and_then(|p| p.fields.iter().find(|f| f.wire_name == "$type"))
                .and_then(|f| library.nodes.iter().find(|n| n.id == f.slot.type_id));
            if !matches!(tag.map(|n| &n.shape), Some(Shape::String(s)) if s.const_value.as_ref() == Some(&record.wire_tag))
            {
                return Err(failure(
                    &record.identity,
                    Condition::TypeContext,
                    "record tag differs from signature",
                ));
            }
        }
        for token in &self.tokens {
            check(&token.identity, "token", None)?;
            if !library.definitions.iter().any(|d|d.id == token.identity && matches!(&d.shape,SignatureDefinitionShape::Symbol(symbol) if symbol == &token.wire_symbol)) { return Err(failure(&token.identity,Condition::TypeContext,"token symbol differs from signature")); }
        }
        for set in &self.permission_sets {
            check(&set.identity, "permission-set", Some(&set.marker_type))?;
            if !library
                .nodes
                .iter()
                .any(|n| n.id == set.marker_type && n.shape == Shape::Unit)
            {
                return Err(failure(
                    &set.identity,
                    Condition::TypeContext,
                    "permission-set requires Unit marker",
                ));
            }
            for permission in &set.permissions {
                if *permission
                    != interpret_permission(
                        &permission.declaration,
                        &IncludeContext::Unavailable,
                        &library.profile,
                    )
                {
                    return Err(failure(
                        &set.identity,
                        Condition::InvalidPermission,
                        "permission interpretation differs from declaration",
                    ));
                }
            }
        }
        for operation in &self.operations {
            check(
                &operation.identity,
                match operation.kind {
                    OperationKind::Query => "query",
                    OperationKind::Procedure => "procedure",
                },
                None,
            )?;
            self.validate_definition_origin(&operation.identity, &operation.source)?;
            self.validate_auth(&operation.auth_basis)?;
            let primary = library
                .definitions
                .iter()
                .find(|d| d.id == operation.identity)
                .ok_or_else(|| {
                    failure(
                        &operation.identity,
                        Condition::UnresolvedReference,
                        "missing operation",
                    )
                })?;
            let SignatureDefinitionShape::Operation(contract) = &primary.shape else {
                return Err(failure(
                    &operation.identity,
                    Condition::TypeContext,
                    "operation signature required",
                ));
            };
            if contract.effect != necoherence::semantic_types::EffectPoint::HttpRequestResponse {
                return Err(failure(
                    &operation.identity,
                    Condition::TypeContext,
                    "operation effect differs from HTTP request/response",
                ));
            }
            self.validate_body(&operation.input, library)?;
            self.validate_body(&operation.output, library)?;
            let method = if operation.kind == OperationKind::Query {
                "GET"
            } else {
                "POST"
            };
            if operation.method != method
                || operation.path != format!("/xrpc/{}", operation.identity)
            {
                return Err(failure(
                    &operation.identity,
                    Condition::TypeContext,
                    "operation HTTP method/path mismatch",
                ));
            }
            for (port, type_id) in [
                ("params", &operation.params),
                ("input", &operation.input.type_id),
            ] {
                require_type(library, type_id)?;
                if !contract
                    .inputs
                    .iter()
                    .any(|p| p.id == port && p.contract.type_id == *type_id)
                {
                    return Err(failure(
                        &operation.identity,
                        Condition::TypeContext,
                        "operation input TypeId differs from signature port",
                    ));
                }
            }
            require_type(library, &operation.output.type_id)?;
            if !contract.outcomes.iter().any(|o| {
                o.id == "success"
                    && o.value_ports
                        .iter()
                        .any(|p| p.contract.type_id == operation.output.type_id)
            }) {
                return Err(failure(
                    &operation.identity,
                    Condition::TypeContext,
                    "output TypeId differs from success port",
                ));
            }
            self.validate_errors(&operation.declared_errors, library)?;
            for error in &operation.declared_errors {
                if !contract.outcomes.iter().any(|o|o.id == error.outcome_id && o.form == necoherence::type_signatures::OutcomeForm::DeclaredFailure && matches!(&o.cause,OutcomeCause::ValueContract { origin } if origin == &error.source) && o.value_ports.iter().any(|p|p.contract.type_id == error.type_id)) {
                    return Err(failure(&operation.identity,Condition::TypeContext,"declared error is disconnected from its origin and failure value port"));
                }
            }
            let value_failures = contract
                .outcomes
                .iter()
                .filter(|o| {
                    o.form == necoherence::type_signatures::OutcomeForm::DeclaredFailure
                        && matches!(o.cause, OutcomeCause::ValueContract { .. })
                })
                .count();
            if value_failures != operation.declared_errors.len() {
                return Err(failure(
                    &operation.identity,
                    Condition::UnresolvedReference,
                    "all Lexicon failure outcomes require declared errors",
                ));
            }
            let outcomes: BTreeSet<_> = contract
                .outcomes
                .iter()
                .filter(|o| matches!(o.cause, OutcomeCause::ExternalCondition { .. }))
                .map(|o| o.id.clone())
                .collect();
            if outcomes != operation.external_outcomes.iter().cloned().collect()
                || operation.external_outcomes.len() != outcomes.len()
            {
                return Err(failure(
                    &operation.identity,
                    Condition::UnresolvedReference,
                    "external outcomes differ from operation contract",
                ));
            }
            for outcome in &contract.outcomes {
                if outcome.form == necoherence::type_signatures::OutcomeForm::DeclaredFailure
                    && outcome.value_ports.is_empty()
                {
                    return Err(failure(
                        &operation.identity,
                        Condition::MissingAttribute,
                        "empty declared failure value ports",
                    ));
                }
                for port in &outcome.value_ports {
                    require_type(library, &port.contract.type_id)?;
                }
            }
        }
        for subscription in &self.subscriptions {
            check(&subscription.identity, "subscription", None)?;
            require_type(library, &subscription.params)?;
            require_type(library, &subscription.message.type_id)?;
            self.validate_definition_origin(&subscription.identity, &subscription.source)?;
            self.validate_auth(&subscription.auth_basis)?;
            self.validate_body(&subscription.message, library)?;
            let params = crate::identity::type_id(&subscription.identity, "/defs/main/parameters");
            if params != subscription.params {
                return Err(failure(
                    &subscription.identity,
                    Condition::TypeContext,
                    "subscription parameters differ from the definition TypeId",
                ));
            }
            if subscription.method != "GET" || subscription.path != format!("/xrpc/{}",subscription.identity) || !library.definitions.iter().any(|d|d.id == subscription.identity && matches!(&d.shape,SignatureDefinitionShape::Message(t) if t == &subscription.message.type_id)) { return Err(failure(&subscription.identity,Condition::TypeContext,"subscription method/path/message mismatch")); }
            self.validate_errors(&subscription.declared_errors, library)?;
        }
        if typed.len() != self.definitions.len() {
            return Err(failure(
                "/adapter",
                Condition::UnresolvedReference,
                "every definition requires exactly one typed AT declaration",
            ));
        }
        for attr in &self.unsupported_attributes {
            self.validate_attribute(attr, library)?;
        }
        for issue in &self.semantic_issues {
            self.validate_issue(issue, library)?;
        }
        for constraint in &self.constraints {
            require_type(library, &constraint.type_id)?;
            external::validate_provenance_origin(&constraint.source, &self.sources)?;
            if constraint.condition.is_empty() || constraint.owner.is_empty() {
                return Err(failure(
                    "/constraints",
                    Condition::MissingAttribute,
                    "constraint requires owner and condition",
                ));
            }
        }
        self.validate_external(library)?;
        Ok(())
    }
    fn validate_definition_origin(&self, identity: &str, origin: &Origin) -> Result<()> {
        let definition = self
            .definitions
            .iter()
            .find(|d| d.identity == identity)
            .ok_or_else(|| {
                failure(
                    identity,
                    Condition::UnresolvedReference,
                    "missing declaration definition",
                )
            })?;
        if definition.source != *origin {
            return Err(failure(
                identity,
                Condition::SourceIdentity,
                "declaration source differs from definition origin",
            ));
        }
        external::validate_provenance_origin(origin, &self.sources)
    }
    fn validate_body(&self, body: &AtBody, library: &TypeSignatureLibrary) -> Result<()> {
        let node = library
            .nodes
            .iter()
            .find(|n| n.id == body.type_id)
            .ok_or_else(|| {
                failure(
                    &body.type_id,
                    Condition::UnresolvedReference,
                    "body type is unresolved",
                )
            })?;
        let valid = match &node.shape {
            Shape::Unit => body.encoding.is_none(),
            Shape::RawBody { encoding } => body.encoding.as_ref() == Some(encoding),
            _ => body.encoding.as_ref().is_none_or(|e| !e.is_empty()),
        };
        if valid {
            Ok(())
        } else {
            Err(failure(
                &body.type_id,
                Condition::TypeContext,
                "body encoding differs from its value shape",
            ))
        }
    }
    fn validate_auth(&self, basis: &AuthBasis) -> Result<()> {
        if basis.owner.is_empty() || basis.evidence.is_empty() || basis.origins.is_empty() {
            return Err(failure(
                "/auth_basis",
                Condition::MissingAttribute,
                "auth basis requires owner, evidence and origins",
            ));
        }
        for origin in &basis.origins {
            external::validate_provenance_origin(origin, &self.sources)?;
        }
        Ok(())
    }
    fn validate_errors(
        &self,
        errors: &[AtDeclaredError],
        library: &TypeSignatureLibrary,
    ) -> Result<()> {
        let mut names = BTreeSet::new();
        for error in errors {
            if !names.insert(&error.name) {
                return Err(failure(
                    "/errors",
                    Condition::DuplicateName,
                    "duplicate declared error",
                ));
            }
            if error.name.is_empty()
                || !error.name.is_ascii()
                || error.name.bytes().any(|b| b.is_ascii_whitespace())
                || error.outcome_id != format!("error:{}", error.name)
            {
                return Err(failure(
                    "/errors",
                    Condition::AttributeType,
                    "invalid declared error name/outcome",
                ));
            }
            require_type(library, &error.type_id)?;
            external::validate_provenance_origin(&error.source, &self.sources)?;
        }
        Ok(())
    }
    fn validate_attribute(
        &self,
        attr: &AtUnsupportedAttribute,
        library: &TypeSignatureLibrary,
    ) -> Result<()> {
        if attr.status != AtSemanticStatus::Pending || attr.owner.is_empty() || attr.key.is_empty()
        {
            return Err(failure(
                &attr.pointer,
                Condition::MissingAttribute,
                "unsupported attribute requires pending status, owner and key",
            ));
        }
        self.validate_target(&attr.target, library)?;
        external::validate_provenance_origin(&attr.evidence, &self.sources)
    }
    fn validate_issue(
        &self,
        issue: &AtSemanticIssue,
        library: &TypeSignatureLibrary,
    ) -> Result<()> {
        self.validate_target(&issue.target, library)?;
        if issue.owner.is_empty()
            || issue.evidence.is_empty()
            || issue.status != AtSemanticStatus::Pending
        {
            return Err(failure(
                &issue.path,
                Condition::MissingAttribute,
                "semantic issue requires owner, evidence and pending status",
            ));
        }
        for origin in &issue.evidence {
            external::validate_provenance_origin(origin, &self.sources)?;
        }
        Ok(())
    }
    fn validate_target(&self, target: &str, library: &TypeSignatureLibrary) -> Result<()> {
        if library.definitions.iter().any(|d| d.id == target)
            || library.nodes.iter().any(|n| n.id == target)
            || library.groups.iter().any(|g| g.id == target)
        {
            Ok(())
        } else {
            Err(failure(
                target,
                Condition::UnresolvedReference,
                "metadata target is unresolved",
            ))
        }
    }
    fn validate_external(&self, library: &TypeSignatureLibrary) -> Result<()> {
        let mut base = library.clone();
        for definition in &mut base.definitions {
            if let SignatureDefinitionShape::Operation(operation) = &mut definition.shape {
                operation
                    .outcomes
                    .retain(|o| !matches!(o.cause, OutcomeCause::ExternalCondition { .. }));
            }
        }
        base.provenance.retain(|p|!matches!(&p.target,AnnotationTarget::Outcome{outcome,..} if outcome.starts_with("external:")));
        let auth = self
            .operations
            .iter()
            .map(|o| (o.identity.clone(), o.auth_basis.clone()))
            .collect();
        let expected = external::apply_external_conditions(&base, &self.external, &auth)?;
        let external_origin = |p: &&ProvenanceBinding| matches!(&p.target,AnnotationTarget::Outcome { outcome,.. } if outcome.starts_with("external:"));
        let mut actual_origins: Vec<_> =
            library.provenance.iter().filter(external_origin).collect();
        let mut expected_origins: Vec<_> =
            expected.provenance.iter().filter(external_origin).collect();
        actual_origins.sort_by_key(|p| format!("{:?}", p.target));
        expected_origins.sort_by_key(|p| format!("{:?}", p.target));
        if actual_origins != expected_origins {
            return Err(failure("/external/origins",Condition::SourceIdentity,"external outcome provenance differs from condition specification and operation root"));
        }
        for definition in &library.definitions {
            if let SignatureDefinitionShape::Operation(operation) = &definition.shape {
                let original: Vec<_> = operation
                    .outcomes
                    .iter()
                    .filter(|o| matches!(o.cause, OutcomeCause::ExternalCondition { .. }))
                    .collect();
                let expected = expected
                    .definitions
                    .iter()
                    .find(|d| d.id == definition.id)
                    .ok_or_else(|| {
                        failure(
                            &definition.id,
                            Condition::UnresolvedReference,
                            "external operation unresolved",
                        )
                    })?;
                if let SignatureDefinitionShape::Operation(expected) = &expected.shape {
                    let projected: Vec<_> = expected
                        .outcomes
                        .iter()
                        .filter(|o| matches!(o.cause, OutcomeCause::ExternalCondition { .. }))
                        .collect();
                    if original != projected {
                        return Err(failure(
                            &definition.id,
                            Condition::TypeContext,
                            "external outcome differs from rooted condition catalog",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::load_product_constraints;
    use crate::failure::Condition;
    use necoherence::type_signatures::TypeSignatureLibrary;
    use std::error::Error;

    #[test]
    fn at_declarations_constraints_failure_names_condition() {
        let profile = necoherence::semantic_exchange::decode_value_profile(include_str!(
            "../../inputs/profile/atproto-data-model/profile.json"
        ))
        .unwrap();
        let library = TypeSignatureLibrary {
            schema: "ncoh-type-signatures@1".to_owned(),
            identity: "example.library".to_owned(),
            revision: "1".to_owned(),
            profile,
            sources: Vec::new(),
            provenance: Default::default(),
            groups: Default::default(),
            annotations: Default::default(),
            nodes: Vec::new(),
            definitions: Vec::new(),
        };
        let error =
            load_product_constraints(br#"{"schema":"lexicon-product-declarations@1"}"#, &library)
                .unwrap_err();
        assert!(error.source().is_none());
        assert_eq!(error.condition, Condition::MissingAttribute);
        assert_eq!(error.path, "/files");
    }
}
