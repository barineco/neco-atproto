use crate::{
    failure::{AdapterFailure, Condition, Phase, Result},
    identity::{child_pointer, definition_id, valid_nsid},
    json::{self, ExactJson},
    policy::TranslationPolicy,
};
use necoherence::{
    semantic_types::{Origin, SourceIdentity},
    type_signatures::ValueSemanticProfile,
};
use num_bigint::BigInt;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn valid_mime_pattern(pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let Some((top, sub)) = pattern.split_once('/') else {
        return false;
    };
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'+-.^_`|~".contains(&b))
    };
    (top == "*" && sub == "*") || (token(top) && (sub == "*" || token(sub)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDocument {
    pub repository: String,
    pub revision: String,
    pub path: String,
    pub content_digest: String,
    pub expected_identity: String,
    pub bytes: Vec<u8>,
}
impl SourceDocument {
    pub fn source_identity(&self) -> SourceIdentity {
        SourceIdentity {
            repository: self.repository.clone(),
            revision: self.revision.clone(),
            path: self.path.clone(),
            content_digest: self.content_digest.clone(),
        }
    }
}
pub fn content_digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DefinitionKind {
    Boolean,
    Integer,
    String,
    Bytes,
    CidLink,
    Blob,
    Object,
    Params,
    Array,
    Ref,
    Union,
    Record,
    Unknown,
    Token,
    Query,
    Procedure,
    Subscription,
    PermissionSet,
    Permission,
}
impl DefinitionKind {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "boolean" => Self::Boolean,
            "integer" => Self::Integer,
            "string" => Self::String,
            "bytes" => Self::Bytes,
            "cid-link" => Self::CidLink,
            "blob" => Self::Blob,
            "object" => Self::Object,
            "params" => Self::Params,
            "array" => Self::Array,
            "ref" => Self::Ref,
            "union" => Self::Union,
            "record" => Self::Record,
            "unknown" => Self::Unknown,
            "token" => Self::Token,
            "query" => Self::Query,
            "procedure" => Self::Procedure,
            "subscription" => Self::Subscription,
            "permission-set" => Self::PermissionSet,
            "permission" => Self::Permission,
            _ => return None,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub pointer: String,
    pub key: String,
    pub value: ExactJson,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributeStatus {
    Pending,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedAttribute {
    pub target: String,
    pub key: String,
    pub pointer: String,
    pub value: ExactJson,
    pub owner: String,
    pub evidence: Origin,
    pub status: AttributeStatus,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticStatus {
    Accepted,
    Pending,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticIssue {
    pub target: String,
    pub path: String,
    pub condition: Condition,
    pub owner: String,
    pub evidence: Vec<Origin>,
    pub status: SemanticStatus,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDefinition {
    pub id: String,
    pub name: String,
    pub kind: DefinitionKind,
    pub source: SourceIdentity,
    pub pointer: String,
    pub schema: ExactJson,
    pub metadata: Vec<Metadata>,
    pub unknown_attributes: Vec<UnsupportedAttribute>,
    pub semantic_status: SemanticStatus,
    pub issues: Vec<SemanticIssue>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDocument {
    pub id: String,
    pub source: SourceIdentity,
    pub value: ExactJson,
    pub metadata: Vec<Metadata>,
    pub unknown_attributes: Vec<UnsupportedAttribute>,
    pub definitions: Vec<ParsedDefinition>,
    pub semantic_status: SemanticStatus,
}

pub(crate) fn fail(path: &str, condition: Condition, detail: impl Into<String>) -> AdapterFailure {
    AdapterFailure::new(Phase::Document, path, condition, detail)
}
pub(crate) fn object<'a>(value: &'a ExactJson, path: &str) -> Result<&'a [(String, ExactJson)]> {
    value
        .object()
        .ok_or_else(|| fail(path, Condition::AttributeType, "expected object"))
}
pub(crate) fn required<'a>(value: &'a ExactJson, key: &str, path: &str) -> Result<&'a ExactJson> {
    value
        .get(key)
        .ok_or_else(|| fail(&child_pointer(path, key), Condition::MissingAttribute, key))
}
pub(crate) fn text<'a>(value: &'a ExactJson, key: &str, path: &str) -> Result<&'a str> {
    required(value, key, path)?.text().ok_or_else(|| {
        fail(
            &child_pointer(path, key),
            Condition::AttributeType,
            "expected string",
        )
    })
}
pub(crate) fn opt_text(value: &ExactJson, key: &str, path: &str) -> Result<Option<String>> {
    value
        .get(key)
        .map(|v| {
            v.text().map(str::to_owned).ok_or_else(|| {
                fail(
                    &child_pointer(path, key),
                    Condition::AttributeType,
                    "expected string",
                )
            })
        })
        .transpose()
}
pub(crate) fn opt_bool(value: &ExactJson, key: &str, path: &str) -> Result<Option<bool>> {
    value
        .get(key)
        .map(|v| {
            v.boolean().ok_or_else(|| {
                fail(
                    &child_pointer(path, key),
                    Condition::AttributeType,
                    "expected boolean",
                )
            })
        })
        .transpose()
}
pub(crate) fn opt_int(
    value: &ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<necoherence::Integer>> {
    value
        .get(key)
        .map(|v| {
            v.integer().map(json::to_neco_integer).ok_or_else(|| {
                fail(
                    &child_pointer(path, key),
                    Condition::AttributeType,
                    "expected integer",
                )
            })
        })
        .transpose()
}
pub(crate) fn opt_nat(
    value: &ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<necoherence::Natural>> {
    opt_int(value, key, path)?
        .map(|n| {
            necoherence::Natural::try_from_integer(&n).map_err(|err| {
                fail(
                    &child_pointer(path, key),
                    Condition::InvalidConstraintRange,
                    "expected nonnegative integer",
                )
                .with_source(err)
            })
        })
        .transpose()
}
pub(crate) fn opt_strings(value: &ExactJson, key: &str, path: &str) -> Result<Option<Vec<String>>> {
    value
        .get(key)
        .map(|v| {
            let pointer = child_pointer(path, key);
            let values = v
                .array()
                .ok_or_else(|| fail(&pointer, Condition::AttributeType, "expected array"))?;
            values
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    v.text().map(str::to_owned).ok_or_else(|| {
                        fail(
                            &child_pointer(&pointer, &i.to_string()),
                            Condition::AttributeType,
                            "expected string",
                        )
                    })
                })
                .collect()
        })
        .transpose()
}
pub(crate) fn opt_ints(
    value: &ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<Vec<necoherence::Integer>>> {
    value
        .get(key)
        .map(|v| {
            let pointer = child_pointer(path, key);
            let values = v
                .array()
                .ok_or_else(|| fail(&pointer, Condition::AttributeType, "expected array"))?;
            values
                .iter()
                .enumerate()
                .map(|(i, v)| {
                    v.integer().map(json::to_neco_integer).ok_or_else(|| {
                        fail(
                            &child_pointer(&pointer, &i.to_string()),
                            Condition::AttributeType,
                            "expected integer",
                        )
                    })
                })
                .collect()
        })
        .transpose()
}
fn unique<T: Ord>(values: &[T], path: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    if values.iter().all(|v| seen.insert(v)) {
        Ok(())
    } else {
        Err(fail(
            path,
            Condition::DuplicateName,
            "duplicate array member",
        ))
    }
}
fn range<T: Ord>(minimum: Option<T>, maximum: Option<T>, path: &str) -> Result<()> {
    if matches!((minimum, maximum), (Some(a), Some(b)) if a > b) {
        Err(fail(
            path,
            Condition::InvalidConstraintRange,
            "minimum exceeds maximum",
        ))
    } else {
        Ok(())
    }
}
fn lengths(value: &ExactJson, path: &str, min: &str, max: &str) -> Result<()> {
    range(opt_nat(value, min, path)?, opt_nat(value, max, path)?, path)
}
pub(crate) fn known_attributes(kind: &str) -> &'static [&'static str] {
    match kind {
        "document" => &["lexicon", "id", "defs", "revision"],
        "boolean" => &["type", "const", "default"],
        "integer" => &["type", "minimum", "maximum", "const", "default", "enum"],
        "string" => &[
            "type",
            "format",
            "minLength",
            "maxLength",
            "minGraphemes",
            "maxGraphemes",
            "const",
            "default",
            "enum",
            "knownValues",
        ],
        "bytes" => &["type", "minLength", "maxLength"],
        "cid-link" | "unknown" | "token" => &["type"],
        "blob" => &["type", "accept", "maxSize"],
        "object" => &["type", "properties", "required", "nullable"],
        "params" => &["type", "properties", "required"],
        "array" => &["type", "items", "minLength", "maxLength"],
        "ref" => &["type", "ref"],
        "union" => &["type", "refs", "closed"],
        "record" => &["type", "key", "record"],
        "query" => &["type", "parameters", "output", "errors"],
        "procedure" => &["type", "parameters", "input", "output", "errors"],
        "subscription" => &["type", "parameters", "message", "errors"],
        "permission-set" => &["type", "permissions"],
        "permission" => &[
            "type",
            "resource",
            "aud",
            "inheritAud",
            "action",
            "collection",
            "lxm",
            "accept",
            "attr",
        ],
        "body" => &["encoding", "schema"],
        "message" => &["schema"],
        "error" => &["name"],
        _ => &[],
    }
}
fn is_metadata(key: &str) -> bool {
    matches!(
        key,
        "description" | "title" | "detail" | "title:lang" | "detail:lang"
    )
}
fn collect_attributes(
    value: &ExactJson,
    path: &str,
    kind: &str,
    target: &str,
    source: &SourceIdentity,
    metadata: &mut Vec<Metadata>,
    unknown: &mut Vec<UnsupportedAttribute>,
) -> Result<()> {
    for (key, value) in object(value, path)? {
        let pointer = child_pointer(path, key);
        if is_metadata(key) {
            if key.ends_with(":lang") {
                for (language, text) in object(value, &pointer)? {
                    if text.text().is_none() {
                        return Err(fail(
                            &child_pointer(&pointer, language),
                            Condition::AttributeType,
                            "expected localized string",
                        ));
                    }
                    if !necoherence::semantic_validation::recognize_language_tag(
                        language,
                        necoherence::semantic_validation::LANGUAGE_GRANDFATHERED,
                    ) {
                        return Err(fail(
                            &child_pointer(&pointer, language),
                            Condition::InvalidIdentity,
                            "invalid language tag",
                        ));
                    }
                }
            } else if value.text().is_none() {
                return Err(fail(
                    &pointer,
                    Condition::AttributeType,
                    "expected metadata string",
                ));
            }
            metadata.push(Metadata {
                pointer,
                key: key.clone(),
                value: value.clone(),
            });
        } else if !known_attributes(kind).contains(&key.as_str()) {
            unknown.push(UnsupportedAttribute {
                target: target.to_owned(),
                key: key.clone(),
                pointer: pointer.clone(),
                value: value.clone(),
                owner: source.repository.clone(),
                evidence: Origin {
                    source: source.clone(),
                    locator: vec![pointer],
                },
                status: AttributeStatus::Pending,
            });
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Context {
    Definition,
    Field,
    Item,
    Params,
    ParamField,
    ParamItem,
    Body,
    Message,
    Record,
}
fn check_context(kind: DefinitionKind, context: Context, path: &str) -> Result<()> {
    use DefinitionKind as K;
    let allowed = match context {
        Context::Definition => !matches!(
            kind,
            K::Params | K::Permission | K::Unknown | K::Ref | K::Union
        ),
        Context::Params => kind == K::Params,
        Context::ParamField => matches!(kind, K::Boolean | K::Integer | K::String | K::Array),
        Context::ParamItem => matches!(kind, K::Boolean | K::Integer | K::String),
        Context::Body => matches!(kind, K::Object | K::Ref | K::Union),
        Context::Message => kind == K::Union,
        Context::Record => kind == K::Object,
        Context::Field | Context::Item => matches!(
            kind,
            K::Boolean
                | K::Integer
                | K::String
                | K::Bytes
                | K::CidLink
                | K::Blob
                | K::Array
                | K::Ref
                | K::Union
                | K::Unknown
        ),
    };
    if allowed {
        Ok(())
    } else {
        Err(fail(
            &child_pointer(path, "type"),
            Condition::TypeContext,
            format!("{kind:?} in {context:?}"),
        ))
    }
}
struct Validator<'a> {
    target: &'a str,
    source: &'a SourceIdentity,
    profile: &'a ValueSemanticProfile,
    policy: &'a TranslationPolicy,
    metadata: Vec<Metadata>,
    unknown: Vec<UnsupportedAttribute>,
    issues: Vec<SemanticIssue>,
}
impl Validator<'_> {
    fn attributes(&mut self, value: &ExactJson, path: &str, kind: &str) -> Result<()> {
        collect_attributes(
            value,
            path,
            kind,
            self.target,
            self.source,
            &mut self.metadata,
            &mut self.unknown,
        )
    }
    fn empty_properties_issue(&mut self, path: &str) -> Result<()> {
        let pointer = child_pointer(path, "properties");
        let issue = self
            .policy
            .issue(self.source, self.target, &pointer)
            .ok_or_else(|| {
                fail(
                    &pointer,
                    Condition::MissingRequiredAttribute,
                    "properties is required",
                )
            })?;
        self.issues.push(issue);
        Ok(())
    }
    fn schema(
        &mut self,
        value: &ExactJson,
        path: &str,
        context: Context,
    ) -> Result<DefinitionKind> {
        object(value, path)?;
        let kind_text = text(value, "type", path)?;
        let kind = DefinitionKind::parse(kind_text).ok_or_else(|| {
            fail(
                &child_pointer(path, "type"),
                Condition::UnknownType,
                kind_text,
            )
        })?;
        check_context(kind, context, path)?;
        self.attributes(value, path, kind_text)?;
        use DefinitionKind as K;
        if matches!(kind, K::Boolean | K::Integer | K::String)
            && value.get("const").is_some()
            && value.get("default").is_some()
        {
            return Err(fail(
                &child_pointer(path, "default"),
                Condition::ExclusiveAttributes,
                "const and default coexist",
            ));
        }
        match kind {
            K::Boolean => {
                opt_bool(value, "const", path)?;
                opt_bool(value, "default", path)?;
            }
            K::Integer => {
                let min = opt_int(value, "minimum", path)?;
                let max = opt_int(value, "maximum", path)?;
                range(min.clone(), max.clone(), path)?;
                let enumeration = opt_ints(value, "enum", path)?;
                if let Some(ref values) = enumeration {
                    unique(values, &child_pointer(path, "enum"))?;
                }
                for key in ["const", "default"] {
                    if let Some(number) = opt_int(value, key, path)? {
                        if min.as_ref().is_some_and(|m| &number < m)
                            || max.as_ref().is_some_and(|m| &number > m)
                            || enumeration.as_ref().is_some_and(|e| !e.contains(&number))
                        {
                            return Err(fail(
                                &child_pointer(path, key),
                                Condition::InvalidDefault,
                                "value violates integer constraints",
                            ));
                        }
                    }
                }
            }
            K::String => {
                lengths(value, path, "minLength", "maxLength")?;
                lengths(value, path, "minGraphemes", "maxGraphemes")?;
                let format = opt_text(value, "format", path)?;
                let enumeration = opt_strings(value, "enum", path)?;
                if let Some(ref values) = enumeration {
                    unique(values, &child_pointer(path, "enum"))?;
                }
                opt_strings(value, "knownValues", path)?;
                for key in ["const", "default"] {
                    if let Some(string) = opt_text(value, key, path)? {
                        let size = necoherence::Natural::from(string.len());
                        if opt_nat(value, "minLength", path)?.is_some_and(|m| size < m)
                            || opt_nat(value, "maxLength", path)?.is_some_and(|m| size > m)
                            || enumeration.as_ref().is_some_and(|e| !e.contains(&string))
                        {
                            return Err(fail(
                                &child_pointer(path, key),
                                Condition::InvalidDefault,
                                "value violates string constraints",
                            ));
                        }
                        if let Some(binding) = format.as_ref().and_then(|name| {
                            self.profile
                                .format_bindings
                                .iter()
                                .find(|b| &b.name == name)
                        }) {
                            if !necoherence::semantic_validation::recognize_format(
                                &binding.rule,
                                self.profile.grapheme_rules.as_ref(),
                                &string,
                            ) {
                                return Err(fail(
                                    &child_pointer(path, key),
                                    Condition::InvalidDefault,
                                    "value violates string format",
                                ));
                            }
                        }
                        if let Some(rules) = &self.profile.grapheme_rules {
                            let count = necoherence::Natural::from(
                                necoherence::semantic_validation::grapheme_count(rules, &string),
                            );
                            if opt_nat(value, "minGraphemes", path)?.is_some_and(|m| count < m)
                                || opt_nat(value, "maxGraphemes", path)?.is_some_and(|m| count > m)
                            {
                                return Err(fail(
                                    &child_pointer(path, key),
                                    Condition::InvalidDefault,
                                    "value violates grapheme constraints",
                                ));
                            }
                        }
                    }
                }
            }
            K::Bytes => lengths(value, path, "minLength", "maxLength")?,
            K::Permission => {
                return Err(fail(
                    &child_pointer(path, "type"),
                    Condition::TypeContext,
                    "permission belongs to permission-set",
                ))
            }
            K::CidLink | K::Unknown | K::Token => {}
            K::Blob => {
                opt_nat(value, "maxSize", path)?;
                if opt_strings(value, "accept", path)?
                    .is_some_and(|v| v.iter().any(|p| !valid_mime_pattern(p)))
                {
                    return Err(fail(
                        &child_pointer(path, "accept"),
                        Condition::InvalidConstraintRange,
                        "invalid MIME pattern",
                    ));
                }
            }
            K::Object | K::Params => {
                let properties = match value.get("properties") {
                    Some(properties) => object(properties, &child_pointer(path, "properties"))?,
                    None => {
                        self.empty_properties_issue(path)?;
                        &[]
                    }
                };
                let required_names = opt_strings(value, "required", path)?.unwrap_or_default();
                let nullable_names = opt_strings(value, "nullable", path)?.unwrap_or_default();
                if kind == K::Params && value.get("nullable").is_some() {
                    return Err(fail(
                        &child_pointer(path, "nullable"),
                        Condition::TypeContext,
                        "params has nullable",
                    ));
                }
                for (key, names) in [("required", &required_names), ("nullable", &nullable_names)] {
                    unique(names, &child_pointer(path, key))?;
                    for name in names {
                        if !properties.iter().any(|(k, _)| k == name) {
                            return Err(fail(
                                &child_pointer(path, key),
                                Condition::PresenceName,
                                name,
                            ));
                        }
                    }
                }
                for (name, schema) in properties {
                    self.schema(
                        schema,
                        &child_pointer(&child_pointer(path, "properties"), name),
                        if kind == K::Params {
                            Context::ParamField
                        } else {
                            Context::Field
                        },
                    )?;
                }
            }
            K::Array => {
                lengths(value, path, "minLength", "maxLength")?;
                self.schema(
                    required(value, "items", path)?,
                    &child_pointer(path, "items"),
                    if matches!(context, Context::ParamField) {
                        Context::ParamItem
                    } else {
                        Context::Item
                    },
                )?;
            }
            K::Ref => {
                text(value, "ref", path)?;
            }
            K::Union => {
                let refs = opt_strings(value, "refs", path)?.ok_or_else(|| {
                    fail(
                        &child_pointer(path, "refs"),
                        Condition::MissingAttribute,
                        "refs",
                    )
                })?;
                unique(&refs, &child_pointer(path, "refs"))?;
                if opt_bool(value, "closed", path)? == Some(true) && refs.is_empty() {
                    return Err(fail(
                        &child_pointer(path, "refs"),
                        Condition::EmptyClosedUnion,
                        "empty closed union",
                    ));
                }
            }
            K::Record => {
                let key = text(value, "key", path)?;
                if !(matches!(key, "any" | "tid" | "nsid")
                    || key.strip_prefix("literal:").is_some_and(|value| {
                        self.profile
                            .format_bindings
                            .iter()
                            .find(|binding| binding.name == "record-key")
                            .is_some_and(|binding| {
                                necoherence::semantic_validation::recognize_format(
                                    &binding.rule,
                                    self.profile.grapheme_rules.as_ref(),
                                    value,
                                )
                            })
                    }))
                {
                    return Err(fail(
                        &child_pointer(path, "key"),
                        Condition::InvalidRecordKey,
                        key,
                    ));
                }
                self.schema(
                    required(value, "record", path)?,
                    &child_pointer(path, "record"),
                    Context::Record,
                )?;
            }
            K::Query | K::Procedure | K::Subscription => {
                if let Some(params) = value.get("parameters") {
                    self.schema(params, &child_pointer(path, "parameters"), Context::Params)?;
                }
                if kind != K::Procedure && value.get("input").is_some() {
                    return Err(fail(
                        &child_pointer(path, "input"),
                        Condition::TypeContext,
                        "input belongs to procedure",
                    ));
                }
                if kind == K::Subscription && value.get("output").is_some() {
                    return Err(fail(
                        &child_pointer(path, "output"),
                        Condition::TypeContext,
                        "output belongs to finite call",
                    ));
                }
                if kind != K::Subscription && value.get("message").is_some() {
                    return Err(fail(
                        &child_pointer(path, "message"),
                        Condition::TypeContext,
                        "message belongs to subscription",
                    ));
                }
                for key in ["input", "output", "message"] {
                    if let Some(body) = value.get(key) {
                        self.body(body, &child_pointer(path, key), key == "message")?;
                    }
                }
                if kind == K::Subscription {
                    required(value, "message", path)?;
                }
                if let Some(errors) = value.get("errors") {
                    let error_path = child_pointer(path, "errors");
                    let errors = errors.array().ok_or_else(|| {
                        fail(
                            &error_path,
                            Condition::AttributeType,
                            "expected errors array",
                        )
                    })?;
                    let mut seen = BTreeSet::new();
                    for (i, error) in errors.iter().enumerate() {
                        let pointer = child_pointer(&error_path, &i.to_string());
                        self.attributes(error, &pointer, "error")?;
                        let name = text(error, "name", &pointer)?;
                        if name.is_empty()
                            || name.chars().any(char::is_whitespace)
                            || !seen.insert(name)
                        {
                            return Err(fail(
                                &child_pointer(&pointer, "name"),
                                Condition::DuplicateName,
                                "invalid or duplicate error name",
                            ));
                        }
                    }
                }
            }
            K::PermissionSet => {
                let pointer = child_pointer(path, "permissions");
                let permissions =
                    required(value, "permissions", path)?
                        .array()
                        .ok_or_else(|| {
                            fail(
                                &pointer,
                                Condition::AttributeType,
                                "expected permissions array",
                            )
                        })?;
                for (i, permission) in permissions.iter().enumerate() {
                    self.permission(permission, &child_pointer(&pointer, &i.to_string()))?;
                }
            }
        }
        Ok(kind)
    }
    fn body(&mut self, value: &ExactJson, path: &str, message: bool) -> Result<()> {
        self.attributes(value, path, if message { "message" } else { "body" })?;
        if !message && text(value, "encoding", path)?.is_empty() {
            return Err(fail(
                &child_pointer(path, "encoding"),
                Condition::InvalidConstraintRange,
                "empty encoding",
            ));
        }
        if let Some(schema) = value.get("schema") {
            self.schema(
                schema,
                &child_pointer(path, "schema"),
                if message {
                    Context::Message
                } else {
                    Context::Body
                },
            )?;
        } else if message {
            return Err(fail(
                &child_pointer(path, "schema"),
                Condition::MissingAttribute,
                "message schema",
            ));
        }
        Ok(())
    }
    fn permission(&mut self, value: &ExactJson, path: &str) -> Result<()> {
        self.attributes(value, path, "permission")?;
        if text(value, "type", path)? != "permission" {
            return Err(fail(
                &child_pointer(path, "type"),
                Condition::TypeContext,
                "expected permission",
            ));
        }
        let resource = text(value, "resource", path)?;
        let collections = opt_strings(value, "collection", path)?;
        let actions = opt_strings(value, "action", path)?;
        let methods = opt_strings(value, "lxm", path)?;
        let aud = opt_text(value, "aud", path)?;
        let inherit = opt_bool(value, "inheritAud", path)?;
        opt_strings(value, "accept", path)?;
        opt_strings(value, "attr", path)?;
        if resource == "repo" {
            let collections = collections.ok_or_else(|| {
                fail(
                    &child_pointer(path, "collection"),
                    Condition::MissingAttribute,
                    "collection",
                )
            })?;
            unique(&collections, &child_pointer(path, "collection"))?;
            if collections.is_empty() || collections.iter().any(|v| !valid_nsid(v)) {
                return Err(fail(
                    &child_pointer(path, "collection"),
                    Condition::InvalidPermission,
                    "expected collection NSIDs",
                ));
            }
            if let Some(actions) = actions {
                unique(&actions, &child_pointer(path, "action"))?;
                if actions
                    .iter()
                    .any(|v| !matches!(v.as_str(), "create" | "update" | "delete"))
                {
                    return Err(fail(
                        &child_pointer(path, "action"),
                        Condition::InvalidPermission,
                        "invalid repo action",
                    ));
                }
            }
        } else if resource == "rpc" {
            let methods = methods.ok_or_else(|| {
                fail(
                    &child_pointer(path, "lxm"),
                    Condition::MissingAttribute,
                    "lxm",
                )
            })?;
            if methods.is_empty() || methods.iter().any(|v| !valid_nsid(v)) {
                return Err(fail(
                    &child_pointer(path, "lxm"),
                    Condition::InvalidPermission,
                    "expected method NSIDs",
                ));
            }
            if aud.is_none() && inherit != Some(true) {
                return Err(fail(
                    &child_pointer(path, "aud"),
                    Condition::InvalidPermission,
                    "expected aud string or inheritAud=true",
                ));
            }
        }
        Ok(())
    }
}

pub fn parse_document(
    input: &SourceDocument,
    profile: &ValueSemanticProfile,
) -> Result<ParsedDocument> {
    parse_document_with_profile(input, profile, &TranslationPolicy::strict())
}

fn parse_document_with_profile(
    input: &SourceDocument,
    profile: &ValueSemanticProfile,
    policy: &TranslationPolicy,
) -> Result<ParsedDocument> {
    if input.repository.is_empty() || input.revision.is_empty() || input.path.is_empty() {
        return Err(AdapterFailure::new(
            Phase::Source,
            &input.path,
            Condition::SourceIdentity,
            "repository, revision and path are required",
        ));
    }
    let digest = content_digest(&input.bytes);
    if input.content_digest != digest {
        return Err(AdapterFailure::new(
            Phase::Source,
            &input.path,
            Condition::DigestMismatch,
            format!("expected {}, observed {digest}", input.content_digest),
        ));
    }
    let value = json::parse(&input.bytes)?;
    object(&value, "")?;
    if value.get("lexicon").and_then(ExactJson::integer) != Some(&BigInt::from(1)) {
        return Err(fail(
            "/lexicon",
            Condition::LexiconVersion,
            "expected lexicon=1",
        ));
    }
    let id = text(&value, "id", "")?.to_owned();
    if id != input.expected_identity {
        return Err(AdapterFailure::new(
            Phase::Source,
            "/id",
            Condition::SourceIdentity,
            format!("expected {}, observed {id}", input.expected_identity),
        ));
    }
    if !valid_nsid(&id) {
        return Err(fail("/id", Condition::InvalidIdentity, &id));
    }
    opt_int(&value, "revision", "")?;
    let defs = object(required(&value, "defs", "")?, "/defs")?;
    if defs.is_empty() {
        return Err(fail(
            "/defs",
            Condition::EmptyDefinitions,
            "at least one definition is required",
        ));
    }
    let source = input.source_identity();
    let mut metadata = Vec::new();
    let mut unknown_attributes = Vec::new();
    collect_attributes(
        &value,
        "",
        "document",
        &id,
        &source,
        &mut metadata,
        &mut unknown_attributes,
    )?;
    let mut definitions = Vec::new();
    for (name, schema) in defs {
        let pointer = child_pointer("/defs", name);
        if name.is_empty()
            || name.contains('#')
            || name.contains('@')
            || name.chars().any(char::is_whitespace)
        {
            return Err(fail(
                &pointer,
                Condition::InvalidIdentity,
                "invalid definition name",
            ));
        }
        let identity = definition_id(&id, name);
        let kind = DefinitionKind::parse(text(schema, "type", &pointer)?).ok_or_else(|| {
            fail(
                &child_pointer(&pointer, "type"),
                Condition::UnknownType,
                "unknown Lexicon type",
            )
        })?;
        if matches!(
            kind,
            DefinitionKind::Query
                | DefinitionKind::Procedure
                | DefinitionKind::Subscription
                | DefinitionKind::Record
                | DefinitionKind::PermissionSet
        ) && name != "main"
        {
            return Err(fail(
                &pointer,
                Condition::MainPlacement,
                "primary definition must be main",
            ));
        }
        let mut validator = Validator {
            target: &identity,
            source: &source,
            profile,
            policy,
            metadata: Vec::new(),
            unknown: Vec::new(),
            issues: Vec::new(),
        };
        validator.schema(schema, &pointer, Context::Definition)?;
        validator.metadata.sort_by(|a, b| a.pointer.cmp(&b.pointer));
        validator.unknown.sort_by(|a, b| a.pointer.cmp(&b.pointer));
        let Validator {
            metadata,
            unknown,
            issues,
            ..
        } = validator;
        let semantic_status =
            if issues.is_empty() && unknown.is_empty() && unknown_attributes.is_empty() {
                SemanticStatus::Accepted
            } else {
                SemanticStatus::Pending
            };
        definitions.push(ParsedDefinition {
            id: identity,
            name: name.clone(),
            kind,
            source: source.clone(),
            pointer,
            schema: schema.clone(),
            metadata,
            unknown_attributes: unknown,
            semantic_status,
            issues,
        });
    }
    definitions.sort_by(|a, b| a.id.cmp(&b.id));
    metadata.sort_by(|a, b| a.pointer.cmp(&b.pointer));
    unknown_attributes.sort_by(|a, b| a.pointer.cmp(&b.pointer));
    let semantic_status = if definitions
        .iter()
        .all(|d| d.semantic_status == SemanticStatus::Accepted)
        && unknown_attributes.is_empty()
    {
        SemanticStatus::Accepted
    } else {
        SemanticStatus::Pending
    };
    Ok(ParsedDocument {
        id,
        source,
        value,
        metadata,
        unknown_attributes,
        definitions,
        semantic_status,
    })
}

pub fn parse_documents(
    inputs: &[SourceDocument],
    profile: &ValueSemanticProfile,
) -> Result<Vec<ParsedDocument>> {
    parse_documents_with_policy(inputs, profile, &TranslationPolicy::strict())
}

pub(crate) fn parse_documents_with_policy(
    inputs: &[SourceDocument],
    profile: &ValueSemanticProfile,
    policy: &TranslationPolicy,
) -> Result<Vec<ParsedDocument>> {
    let mut sources = BTreeSet::new();
    let mut identities = BTreeSet::new();
    let mut documents = Vec::new();
    for input in inputs {
        if !sources.insert((&input.repository, &input.revision, &input.path))
            || !identities.insert(&input.expected_identity)
        {
            return Err(AdapterFailure::new(
                Phase::Source,
                &input.path,
                Condition::DuplicateSource,
                &input.expected_identity,
            ));
        }
        documents.push(parse_document_with_profile(input, profile, policy)?);
    }
    documents.sort_by(|a, b| a.id.cmp(&b.id));
    policy.check_used(&documents)?;
    Ok(documents)
}

#[cfg(test)]
mod tests {
    use super::{content_digest, parse_document, SourceDocument};
    use crate::failure::Condition;
    use std::error::Error;

    #[test]
    fn identity_nsid_failure_names_condition() {
        let profile = necoherence::semantic_exchange::decode_value_profile(include_str!(
            "../../inputs/profile/atproto-data-model/profile.json"
        ))
        .unwrap();
        let bytes = br#"{"lexicon":1,"id":"not_an_nsid","defs":{}}"#.to_vec();
        let document = SourceDocument {
            repository: "example/lexicons".to_owned(),
            revision: "rev1".to_owned(),
            path: "invalid.json".to_owned(),
            content_digest: content_digest(&bytes),
            expected_identity: "not_an_nsid".to_owned(),
            bytes,
        };
        let error = parse_document(&document, &profile).unwrap_err();
        assert!(error.source().is_none());
        assert_eq!(error.condition, Condition::InvalidIdentity);
    }
}
