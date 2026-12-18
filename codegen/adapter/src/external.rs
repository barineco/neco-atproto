use crate::{AdapterFailure, Condition, ExactJson, Phase, Result};
use necoherence::{
    semantic_types::{Origin, SourceIdentity},
    type_signatures::*,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthStatus {
    Required,
    Optional,
    None,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthBasis {
    pub status: AuthStatus,
    pub owner: String,
    pub evidence: String,
    #[serde(with = "origins")]
    pub origins: Vec<Origin>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExternalConditionKind {
    Header,
    Authentication,
    Permission,
    RateLimit,
    Proxy,
    Transport,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalConditionSpec {
    pub id: String,
    pub kind: ExternalConditionKind,
    pub statement: String,
    #[serde(with = "origin")]
    pub specification: Origin,
    pub failure_type: TypeId,
    pub outcome_id: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationConditionBinding {
    pub operation: DefinitionId,
    pub condition_id: String,
    #[serde(with = "optional_origin")]
    pub root: Option<Origin>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDeclarations {
    pub schema: String,
    #[serde(with = "sources")]
    pub sources: Vec<SourceIdentity>,
    pub conditions: Vec<ExternalConditionSpec>,
    pub bindings: Vec<OperationConditionBinding>,
}
impl Default for ExternalDeclarations {
    fn default() -> Self {
        Self {
            schema: "atproto-external-conditions@1".into(),
            sources: vec![],
            conditions: vec![],
            bindings: vec![],
        }
    }
}
pub(crate) fn failure(
    path: &str,
    condition: Condition,
    detail: impl Into<String>,
) -> AdapterFailure {
    AdapterFailure::new(Phase::Translation, path, condition, detail)
}
pub(crate) fn validate_provenance_origin(
    origin: &Origin,
    sources: &[SourceIdentity],
) -> Result<()> {
    if !sources.contains(&origin.source) {
        return Err(failure(
            "/origin/source",
            Condition::SourceIdentity,
            "origin source is outside the versioned source manifest",
        ));
    }
    if origin.source.repository.is_empty()
        || origin.source.revision.is_empty()
        || origin.source.path.is_empty()
        || origin.source.content_digest.len() != 64
        || !origin
            .source
            .content_digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(failure(
            "/origin/source",
            Condition::SourceIdentity,
            "source requires repository, revision, path and SHA-256 digest",
        ));
    }
    if origin.locator.iter().any(String::is_empty) {
        return Err(failure(
            "/origin/locator",
            Condition::AttributeType,
            "provenance locator elements must be nonempty strings",
        ));
    }
    Ok(())
}
pub fn validate_origin(origin: &Origin, sources: &[SourceIdentity], section: bool) -> Result<()> {
    validate_provenance_origin(origin, sources)?;
    if !section {
        return Ok(());
    }
    let [tag, _heading, lines, start_raw, end_raw] = origin.locator.as_slice() else {
        return Err(failure(
            "/origin/locator",
            Condition::AttributeType,
            "external specification locator requires [section, heading, lines, start, end]",
        ));
    };
    if tag != "section" || lines != "lines" {
        return Err(failure(
            "/origin/locator",
            Condition::AttributeType,
            "external specification locator requires [section, heading, lines, start, end]",
        ));
    }
    let start = start_raw.parse::<usize>().ok();
    let end = end_raw.parse::<usize>().ok();
    if !matches!(
        (start, end),
        (Some(s), Some(e)) if s > 0 && s <= e && s.to_string() == *start_raw && e.to_string() == *end_raw
    ) {
        return Err(failure(
            "/origin/locator",
            Condition::InvalidConstraintRange,
            "locator line range requires normalized positive integers with start <= end",
        ));
    }
    Ok(())
}

pub fn sdk_selection_auth_basis(
    bytes: &[u8],
    source: &SourceIdentity,
) -> Result<BTreeMap<DefinitionId, AuthBasis>> {
    if crate::content_digest(bytes) != source.content_digest {
        return Err(failure(
            "/sdk-selection",
            Condition::DigestMismatch,
            "SDK selection bytes differ from source digest",
        ));
    }
    let value = crate::parse_json(bytes)?;
    if value.get("schema").and_then(ExactJson::text) != Some("atproto-sdk-selection@1") {
        return Err(failure(
            "/schema",
            Condition::AttributeType,
            "unsupported SDK selection schema",
        ));
    }
    let rows = value
        .get("operations")
        .and_then(ExactJson::array)
        .ok_or_else(|| {
            failure(
                "/operations",
                Condition::MissingAttribute,
                "SDK selection requires operations",
            )
        })?;
    let subscription = value.get("subscription").ok_or_else(|| {
        failure(
            "/subscription",
            Condition::MissingAttribute,
            "SDK selection requires a subscription",
        )
    })?;
    let declared = rows
        .iter()
        .enumerate()
        .map(|(index, row)| (format!("/operations/{index}"), row))
        .chain(std::iter::once(("/subscription".to_owned(), subscription)));
    let mut result = BTreeMap::new();
    for (pointer, row) in declared {
        let identity = row
            .get("identity")
            .and_then(ExactJson::text)
            .ok_or_else(|| {
                failure(
                    &pointer,
                    Condition::MissingAttribute,
                    "SDK selection row requires identity",
                )
            })?;
        let auth = row.get("auth").and_then(ExactJson::text).ok_or_else(|| {
            failure(
                identity,
                Condition::MissingAttribute,
                "SDK selection row requires auth",
            )
        })?;
        let status = match auth {
            "none" => AuthStatus::None,
            "optional-access" => AuthStatus::Optional,
            "access" | "refresh" | "service" | "delegated-service" => AuthStatus::Required,
            other => {
                return Err(failure(
                    identity,
                    Condition::AttributeType,
                    format!("unknown SDK auth {other}"),
                ))
            }
        };
        let origin = Origin {
            source: source.clone(),
            locator: vec![format!("{pointer}/auth")],
        };
        validate_origin(&origin, std::slice::from_ref(source), false)?;
        let basis = AuthBasis {
            status,
            owner: "SDK route policy".into(),
            evidence: format!("auth {auth}"),
            origins: vec![origin],
        };
        if result
            .insert(crate::identity::definition_id(identity, "main"), basis)
            .is_some()
        {
            return Err(failure(
                identity,
                Condition::DuplicateName,
                "duplicate SDK selection identity",
            ));
        }
    }
    Ok(result)
}

pub fn decode_external_declarations(bytes: &[u8]) -> Result<ExternalDeclarations> {
    crate::parse_json(bytes)?;
    let mut declarations: ExternalDeclarations = serde_json::from_slice(bytes).map_err(|e| {
        failure("/external", Condition::AttributeType, e.to_string()).with_source(e)
    })?;
    if declarations.schema != "atproto-external-conditions@1" {
        return Err(failure(
            "/schema",
            Condition::AttributeType,
            "unsupported external declaration schema",
        ));
    }
    declarations.conditions.sort_by(|a, b| a.id.cmp(&b.id));
    declarations
        .bindings
        .sort_by(|a, b| (&a.operation, &a.condition_id).cmp(&(&b.operation, &b.condition_id)));
    declarations.sources.sort_by(|a, b| {
        (&a.repository, &a.revision, &a.path).cmp(&(&b.repository, &b.revision, &b.path))
    });
    Ok(declarations)
}

pub fn apply_external_conditions(
    library: &TypeSignatureLibrary,
    declarations: &ExternalDeclarations,
    auth: &BTreeMap<DefinitionId, AuthBasis>,
) -> Result<TypeSignatureLibrary> {
    if declarations.schema != "atproto-external-conditions@1" {
        return Err(failure(
            "/schema",
            Condition::AttributeType,
            "unsupported external declaration schema",
        ));
    }
    let mut source_ids = BTreeSet::new();
    for source in &declarations.sources {
        if !library.sources.contains(source) {
            return Err(failure(
                "/external/sources",
                Condition::SourceIdentity,
                "external source is unresolved in signature library",
            ));
        }
        if !source_ids.insert((&source.repository, &source.revision, &source.path)) {
            return Err(failure(
                "/external/sources",
                Condition::DuplicateSource,
                "duplicate external source identity",
            ));
        }
    }
    for (identity, basis) in auth {
        if !library.definitions.iter().any(|d| {
            d.id == *identity
                && matches!(
                    d.shape,
                    SignatureDefinitionShape::Operation(_) | SignatureDefinitionShape::Message(_)
                )
        }) {
            return Err(failure(
                identity,
                Condition::UnresolvedReference,
                "auth basis requires an operation or subscription definition",
            ));
        }
        if basis.owner.is_empty() || basis.evidence.is_empty() || basis.origins.is_empty() {
            return Err(failure(
                "/auth_basis",
                Condition::MissingAttribute,
                "auth basis requires owner, evidence and origins",
            ));
        }
        for origin in &basis.origins {
            validate_origin(origin, &library.sources, false)?;
        }
    }
    let mut conditions = BTreeMap::new();
    for condition in &declarations.conditions {
        if condition.id.is_empty() || condition.outcome_id != format!("external:{}", condition.id) {
            return Err(failure(
                "/conditions/id",
                Condition::InvalidIdentity,
                "condition requires a nonempty id and external:<id> outcome",
            ));
        }
        if condition.statement.is_empty() {
            return Err(failure(
                "/conditions/statement",
                Condition::MissingAttribute,
                "condition requires a specification statement",
            ));
        }
        validate_origin(&condition.specification, &library.sources, true)?;
        if !library.nodes.iter().any(|n| n.id == condition.failure_type) {
            return Err(failure(
                "/conditions/failure_type",
                Condition::UnresolvedReference,
                &condition.failure_type,
            ));
        }
        if conditions.insert(&condition.id, condition).is_some() {
            return Err(failure(
                "/conditions/id",
                Condition::DuplicateName,
                "duplicate external condition",
            ));
        }
    }
    let mut result = library.clone();
    let mut bindings = BTreeSet::new();
    for binding in &declarations.bindings {
        if !bindings.insert((&binding.operation, &binding.condition_id)) {
            return Err(failure(
                "/bindings",
                Condition::DuplicateName,
                "duplicate operation condition",
            ));
        }
        let condition = conditions.get(&binding.condition_id).ok_or_else(|| {
            failure(
                "/bindings/condition_id",
                Condition::UnresolvedReference,
                &binding.condition_id,
            )
        })?;
        let definition = result
            .definitions
            .iter_mut()
            .find(|d| d.id == binding.operation)
            .ok_or_else(|| {
                failure(
                    "/bindings/operation",
                    Condition::UnresolvedReference,
                    &binding.operation,
                )
            })?;
        let SignatureDefinitionShape::Operation(operation) = &mut definition.shape else {
            return Err(failure(
                "/bindings/operation",
                Condition::TypeContext,
                "external binding requires a finite operation",
            ));
        };
        let Some(root) = &binding.root else {
            continue;
        };
        validate_origin(root, &library.sources, false)?;
        if condition.kind == ExternalConditionKind::Authentication
            && auth
                .get(&binding.operation)
                .is_none_or(|a| !matches!(a.status, AuthStatus::Required | AuthStatus::Optional))
        {
            continue;
        }
        if operation
            .outcomes
            .iter()
            .any(|o| o.id == condition.outcome_id)
        {
            return Err(failure(
                "/bindings",
                Condition::DuplicateName,
                "duplicate operation outcome",
            ));
        }
        operation.outcomes.push(SignatureOutcome {
            id: condition.outcome_id.clone(),
            form: OutcomeForm::DeclaredFailure,
            cause: OutcomeCause::ExternalCondition {
                specification: condition.specification.clone(),
            },
            value_ports: vec![failure_port(&condition.failure_type)],
            produced_resources: vec![],
        });
        result.provenance.push(ProvenanceBinding {
            target: AnnotationTarget::Outcome {
                definition: binding.operation.clone(),
                outcome: condition.outcome_id.clone(),
            },
            origins: vec![condition.specification.clone(), root.clone()],
        });
        operation.outcomes.sort_by(|a, b| a.id.cmp(&b.id));
    }
    for definition in &result.definitions {
        if let SignatureDefinitionShape::Operation(operation) = &definition.shape {
            for outcome in &operation.outcomes {
                if outcome.form == OutcomeForm::DeclaredFailure && outcome.value_ports.is_empty() {
                    return Err(failure(
                        &format!("{}/{}", definition.id, outcome.id),
                        Condition::MissingAttribute,
                        "declared failure requires at least one typed value port",
                    ));
                }
                for port in &outcome.value_ports {
                    if !result.nodes.iter().any(|n| n.id == port.contract.type_id) {
                        return Err(failure(
                            &port.contract.type_id,
                            Condition::UnresolvedReference,
                            "failure or success value port TypeId is unresolved",
                        ));
                    }
                }
            }
        }
    }
    result.provenance.sort_by_key(|p| format!("{:?}", p.target));
    Ok(result)
}
pub(crate) fn failure_port(type_id: &str) -> SignaturePort {
    SignaturePort {
        id: "error".into(),
        contract: SignatureSlot {
            type_id: type_id.into(),
            required: true,
            nullable: false,
        },
    }
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "SourceIdentity", deny_unknown_fields)]
struct SourceSerde {
    repository: String,
    revision: String,
    path: String,
    content_digest: String,
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "Origin", deny_unknown_fields)]
struct OriginSerde {
    #[serde(with = "SourceSerde")]
    source: SourceIdentity,
    locator: Vec<String>,
}
#[derive(Serialize, Deserialize)]
struct OriginValue(#[serde(with = "OriginSerde")] Origin);
#[derive(Serialize, Deserialize)]
struct SourceValue(#[serde(with = "SourceSerde")] SourceIdentity);
pub(crate) mod origin {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        value: &Origin,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        OriginSerde::serialize(value, s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Origin, D::Error> {
        OriginSerde::deserialize(d)
    }
}
pub(crate) mod sources {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        values: &[SourceIdentity],
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        values
            .iter()
            .cloned()
            .map(SourceValue)
            .collect::<Vec<_>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<SourceIdentity>, D::Error> {
        Ok(Vec::<SourceValue>::deserialize(d)?
            .into_iter()
            .map(|v| v.0)
            .collect())
    }
}
pub(crate) mod origins {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        values: &[Origin],
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        values
            .iter()
            .cloned()
            .map(OriginValue)
            .collect::<Vec<_>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Vec<Origin>, D::Error> {
        Ok(Vec::<OriginValue>::deserialize(d)?
            .into_iter()
            .map(|v| v.0)
            .collect())
    }
}
pub(crate) mod optional_origin {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        value: &Option<Origin>,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        value.clone().map(OriginValue).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<Origin>, D::Error> {
        Ok(Option::<OriginValue>::deserialize(d)?.map(|v| v.0))
    }
}
pub(crate) mod exact_json {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        content = "value",
        rename_all = "kebab-case",
        deny_unknown_fields
    )]
    pub(crate) enum ExactValue {
        Null,
        Boolean(bool),
        Integer(String),
        Decimal(String),
        String(String),
        Array(Vec<ExactValue>),
        Object(Vec<ExactMember>),
    }
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ExactMember {
        key: String,
        value: ExactValue,
    }
    impl From<&ExactJson> for ExactValue {
        fn from(value: &ExactJson) -> Self {
            match value {
                ExactJson::Null => Self::Null,
                ExactJson::Bool(value) => Self::Boolean(*value),
                ExactJson::Integer(value) => Self::Integer(value.to_string()),
                ExactJson::Decimal(value) => Self::Decimal(value.clone()),
                ExactJson::String(value) => Self::String(value.clone()),
                ExactJson::Array(values) => Self::Array(values.iter().map(Self::from).collect()),
                ExactJson::Object(values) => Self::Object(
                    values
                        .iter()
                        .map(|(key, value)| ExactMember {
                            key: key.clone(),
                            value: Self::from(value),
                        })
                        .collect(),
                ),
            }
        }
    }
    impl ExactValue {
        pub(crate) fn into_exact(self) -> Result<ExactJson> {
            Ok(match self {
                Self::Null => ExactJson::Null,
                Self::Boolean(value) => ExactJson::Bool(value),
                Self::Integer(value) => match crate::parse_json(value.as_bytes())? {
                    ExactJson::Integer(number) if number.to_string() == value => {
                        ExactJson::Integer(number)
                    }
                    _ => {
                        return Err(failure(
                            "/exact-json",
                            Condition::NumberDomain,
                            "integer requires a normalized integer spelling",
                        ))
                    }
                },
                Self::Decimal(value) => match crate::parse_json(value.as_bytes())? {
                    ExactJson::Decimal(number) => ExactJson::Decimal(number),
                    _ => {
                        return Err(failure(
                            "/exact-json",
                            Condition::NumberDomain,
                            "decimal requires a decimal number spelling",
                        ))
                    }
                },
                Self::String(value) => ExactJson::String(value),
                Self::Array(values) => ExactJson::Array(
                    values
                        .into_iter()
                        .map(Self::into_exact)
                        .collect::<Result<_>>()?,
                ),
                Self::Object(values) => {
                    let mut keys = BTreeSet::new();
                    let mut result = Vec::new();
                    for member in values {
                        if !keys.insert(member.key.clone()) {
                            return Err(failure(
                                "/exact-json",
                                Condition::DuplicateKey,
                                "duplicate exact JSON object member",
                            ));
                        }
                        result.push((member.key, member.value.into_exact()?));
                    }
                    ExactJson::Object(result)
                }
            })
        }
    }
    pub fn serialize<S: serde::Serializer>(
        value: &ExactJson,
        s: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        ExactValue::from(value).serialize(s)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<ExactJson, D::Error> {
        ExactValue::deserialize(d)?
            .into_exact()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::validate_origin;
    use crate::failure::Condition;
    use necoherence::semantic_types::{Origin, SourceIdentity};
    use std::error::Error;

    #[test]
    fn external_origin_failure_names_condition() {
        let source = SourceIdentity {
            repository: "example/repo".to_owned(),
            revision: "rev1".to_owned(),
            path: "spec.md".to_owned(),
            content_digest: "0".repeat(64),
        };
        let origin = Origin {
            source: source.clone(),
            locator: vec![
                "section".to_owned(),
                "Heading".to_owned(),
                "lines".to_owned(),
                "1".to_owned(),
            ],
        };
        let error = validate_origin(&origin, &[source], true).unwrap_err();
        assert!(error.source().is_none());
        assert_eq!(error.condition, Condition::AttributeType);
    }
}
