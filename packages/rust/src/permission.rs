use crate::adapter;
use necoherence::semantic_codegen_runtime as rt;
pub use necoherence::semantic_codegen_runtime::JsonValue as ExactJson;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncludeContext {
    Unavailable,
    Resolved { audience: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    Allowed,
    Denied,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepoAction {
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionRequest {
    Repo {
        collection: String,
        action: RepoAction,
    },
    Rpc {
        lxm: String,
        aud: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDomain {
    PermissionSet,
    Granular,
    DeclaredData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    Any,
    Service(String),
    Inherit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnderstoodPermission {
    Repo {
        collections: Vec<String>,
        actions: Vec<RepoAction>,
    },
    Rpc {
        methods: Vec<String>,
        audience: Audience,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionReason {
    KnownResource,
    UnknownFields(Vec<String>),
    UnsupportedResource(String),
    Invalid(String),
    OutsideGrammar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterpretationStatus {
    Understood,
    Pending,
    Ignored,
    DeclaredData,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PermissionInterpretation {
    pub status: InterpretationStatus,
    pub reason: PermissionReason,
    pub declaration: ExactJson,
    pub unknown: BTreeMap<String, ExactJson>,
    pub understood: Option<UnderstoodPermission>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PermissionSet {
    pub identity: String,
    pub permissions: Vec<ExactJson>,
}

#[derive(Debug)]
pub struct PermissionFailure {
    pub pointer: String,
    pub condition: &'static str,
    pub observed: String,
    cause: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Display for PermissionFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} at {}: {}",
            self.condition, self.pointer, self.observed
        )
    }
}

impl std::error::Error for PermissionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

fn failure(
    pointer: &str,
    condition: &'static str,
    observed: impl Into<String>,
) -> PermissionFailure {
    PermissionFailure {
        pointer: pointer.to_owned(),
        condition,
        observed: observed.into(),
        cause: None,
    }
}

fn failure_with_source(
    pointer: &str,
    condition: &'static str,
    cause: impl std::error::Error + Send + Sync + 'static,
) -> PermissionFailure {
    PermissionFailure {
        pointer: pointer.to_owned(),
        condition,
        observed: cause.to_string(),
        cause: Some(Box::new(cause)),
    }
}

fn member<'a>(value: &'a ExactJson, field: &str) -> Option<&'a ExactJson> {
    match value {
        ExactJson::Obj(fields) => fields
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value),
        _ => None,
    }
}

fn text(value: &ExactJson) -> Option<&str> {
    match value {
        ExactJson::Str(value) => Some(value),
        _ => None,
    }
}

fn child_pointer(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

fn metadata(value: &ExactJson, path: &str) -> Result<(), PermissionFailure> {
    if !matches!(value, ExactJson::Obj(_)) {
        return Err(failure(path, "type", "expected object"));
    }
    for key in ["description", "title", "detail"] {
        if member(value, key).is_some_and(|value| text(value).is_none()) {
            return Err(failure(
                &child_pointer(path, key),
                "type",
                "expected metadata string",
            ));
        }
    }
    for key in ["title:lang", "detail:lang"] {
        if let Some(value) = member(value, key) {
            let pointer = child_pointer(path, key);
            let fields = match value {
                ExactJson::Obj(fields) => fields,
                _ => return Err(failure(&pointer, "type", "expected language map")),
            };
            for (language, value) in fields {
                let pointer = child_pointer(&pointer, language);
                if text(value).is_none() {
                    return Err(failure(&pointer, "type", "expected localized string"));
                }
                if !necoherence::semantic_validation::recognize_language_tag(
                    language,
                    necoherence::semantic_validation::LANGUAGE_GRANDFATHERED,
                ) {
                    return Err(failure(&pointer, "language", "invalid language tag"));
                }
            }
        }
    }
    Ok(())
}

pub fn admit_permission_set(
    identity: &str,
    definition: &ExactJson,
) -> Result<PermissionSet, PermissionFailure> {
    if !valid_nsid(identity) {
        return Err(failure("/id", "nsid", identity));
    }
    if member(definition, "type").and_then(text) != Some("permission-set") {
        return Err(failure(
            "/defs/main/type",
            "type_context",
            "expected permission-set",
        ));
    }
    metadata(definition, "/defs/main")?;
    let permissions = match member(definition, "permissions") {
        Some(ExactJson::Arr(values)) => values,
        None => {
            return Err(failure(
                "/defs/main/permissions",
                "required",
                "missing permissions",
            ))
        }
        _ => return Err(failure("/defs/main/permissions", "type", "expected array")),
    };
    for (index, value) in permissions.iter().enumerate() {
        let pointer = format!("/defs/main/permissions/{index}");
        metadata(value, &pointer)?;
        if member(value, "type").and_then(text) != Some("permission") {
            return Err(failure(
                &format!("{pointer}/type"),
                "type_context",
                "expected permission",
            ));
        }
        if member(value, "resource").and_then(text).is_none() {
            return Err(failure(
                &format!("{pointer}/resource"),
                "type",
                "expected resource string",
            ));
        }
        for field in ["collection", "action", "lxm", "accept", "attr"] {
            if let Some(field_value) = member(value, field) {
                let values = match field_value {
                    ExactJson::Arr(values) => values,
                    _ => {
                        return Err(failure(
                            &format!("{pointer}/{field}"),
                            "type",
                            "expected string array",
                        ))
                    }
                };
                for (index, value) in values.iter().enumerate() {
                    if text(value).is_none() {
                        return Err(failure(
                            &format!("{pointer}/{field}/{index}"),
                            "type",
                            "expected string",
                        ));
                    }
                }
            }
        }
        if member(value, "aud").is_some_and(|value| text(value).is_none()) {
            return Err(failure(
                &format!("{pointer}/aud"),
                "type",
                "expected string",
            ));
        }
        if member(value, "inheritAud").is_some_and(|value| !matches!(value, ExactJson::Bool(_))) {
            return Err(failure(
                &format!("{pointer}/inheritAud"),
                "type",
                "expected boolean",
            ));
        }
        match member(value, "resource").and_then(text) {
            Some("repo") => {
                names(value, "collection", PermissionDomain::PermissionSet).map_err(
                    |observed| {
                        failure(
                            &format!("{pointer}/collection"),
                            "invalid_permission",
                            observed,
                        )
                    },
                )?;
                if member(value, "action").is_some() {
                    let actions = strings(value, "action").map_err(|observed| {
                        failure(&format!("{pointer}/action"), "invalid_permission", observed)
                    })?;
                    if actions
                        .iter()
                        .any(|action| !matches!(action.as_str(), "create" | "update" | "delete"))
                    {
                        return Err(failure(
                            &format!("{pointer}/action"),
                            "invalid_permission",
                            "invalid repo action",
                        ));
                    }
                }
            }
            Some("rpc") => {
                names(value, "lxm", PermissionDomain::PermissionSet).map_err(|observed| {
                    failure(&format!("{pointer}/lxm"), "invalid_permission", observed)
                })?;
                let aud = member(value, "aud").and_then(text);
                if aud.is_none()
                    && !matches!(member(value, "inheritAud"), Some(ExactJson::Bool(true)))
                {
                    return Err(failure(
                        &format!("{pointer}/aud"),
                        "invalid_permission",
                        "expected aud or inheritAud",
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(PermissionSet {
        identity: identity.to_owned(),
        permissions: permissions.clone(),
    })
}

pub fn admit_permission_set_document(
    document: &ExactJson,
) -> Result<PermissionSet, PermissionFailure> {
    metadata(document, "")?;
    if !matches!(member(document, "lexicon"), Some(ExactJson::Int(value)) if value == &1.into()) {
        return Err(failure("/lexicon", "version", "expected lexicon=1"));
    }
    let identity = member(document, "id")
        .and_then(text)
        .ok_or_else(|| failure("/id", "required", "missing NSID"))?;
    if !valid_nsid(identity) {
        return Err(failure("/id", "nsid", identity));
    }
    if member(document, "revision").is_some_and(|value| !matches!(value, ExactJson::Int(_))) {
        return Err(failure("/revision", "type", "expected integer"));
    }
    let definitions = member(document, "defs")
        .ok_or_else(|| failure("/defs", "required", "missing definitions"))?;
    let fields = match definitions {
        ExactJson::Obj(fields) if !fields.is_empty() => fields,
        _ => return Err(failure("/defs", "type", "expected nonempty object")),
    };
    let generation = adapter::initialize().map_err(|cause| PermissionFailure {
        pointer: String::new(),
        condition: "profile",
        observed: cause.to_string(),
        cause: Some(Box::new(cause)),
    })?;
    let profile = generation.graph().profile();
    for (name, definition) in fields {
        let pointer = child_pointer("/defs", name);
        if name.is_empty() || name.contains(['#', '@']) || name.chars().any(char::is_whitespace) {
            return Err(failure(&pointer, "identity", "invalid definition name"));
        }
        schema_metadata(definition, &pointer)?;
        let kind = required_text(definition, "type", &pointer)?;
        match kind {
            "permission-set" | "record" | "query" | "procedure" | "subscription"
                if name != "main" =>
            {
                return Err(failure(
                    &pointer,
                    "main_placement",
                    "primary definition requires main",
                ));
            }
            "permission" | "params" | "unknown" | "ref" | "union" => {
                return Err(failure(
                    &child_pointer(&pointer, "type"),
                    "TypeContext",
                    "sub-type requires a containing schema",
                ));
            }
            "permission-set" | "record" | "query" | "procedure" | "subscription" | "boolean"
            | "integer" | "string" | "bytes" | "cid-link" | "blob" | "object" | "array"
            | "token" => {}
            _ => {
                return Err(failure(
                    &child_pointer(&pointer, "type"),
                    "unknown_type",
                    kind,
                ))
            }
        }
        if kind != "permission-set" {
            validate_schema(definition, &pointer, SchemaContext::Definition, profile)?;
        }
    }
    let main = member(definitions, "main")
        .ok_or_else(|| failure("/defs/main", "required", "missing permission set"))?;
    admit_permission_set(identity, main)
}

#[derive(Clone, Copy)]
enum SchemaContext {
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

fn schema_metadata(value: &ExactJson, path: &str) -> Result<(), PermissionFailure> {
    metadata(value, path).map_err(|mut failure| {
        failure.condition = match failure.condition {
            "type" => "AttributeType",
            "language" => "InvalidIdentity",
            condition => condition,
        };
        failure
    })
}

fn required<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<&'a ExactJson, PermissionFailure> {
    member(value, key).ok_or_else(|| {
        failure(
            &child_pointer(path, key),
            "MissingAttribute",
            format!("missing {key}"),
        )
    })
}

fn required_text<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<&'a str, PermissionFailure> {
    text(required(value, key, path)?).ok_or_else(|| {
        failure(
            &child_pointer(path, key),
            "AttributeType",
            "expected string",
        )
    })
}

fn optional_text<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<&'a str>, PermissionFailure> {
    member(value, key)
        .map(|value| {
            text(value).ok_or_else(|| {
                failure(
                    &child_pointer(path, key),
                    "AttributeType",
                    "expected string",
                )
            })
        })
        .transpose()
}

fn optional_bool(
    value: &ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<bool>, PermissionFailure> {
    member(value, key)
        .map(|value| match value {
            ExactJson::Bool(value) => Ok(*value),
            _ => Err(failure(
                &child_pointer(path, key),
                "AttributeType",
                "expected boolean",
            )),
        })
        .transpose()
}

fn optional_integer<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<&'a rt::Integer>, PermissionFailure> {
    member(value, key)
        .map(|value| match value {
            ExactJson::Int(value) => Ok(value),
            _ => Err(failure(
                &child_pointer(path, key),
                "AttributeType",
                "expected integer",
            )),
        })
        .transpose()
}

fn optional_natural(
    value: &ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<rt::Natural>, PermissionFailure> {
    optional_integer(value, key, path)?
        .map(|value| {
            rt::Natural::try_from_integer(value).map_err(|err| {
                failure_with_source(&child_pointer(path, key), "InvalidConstraintRange", err)
            })
        })
        .transpose()
}

fn optional_array<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<&'a [ExactJson]>, PermissionFailure> {
    member(value, key)
        .map(|value| match value {
            ExactJson::Arr(values) => Ok(values.as_slice()),
            _ => Err(failure(
                &child_pointer(path, key),
                "AttributeType",
                "expected array",
            )),
        })
        .transpose()
}

fn optional_strings<'a>(
    value: &'a ExactJson,
    key: &str,
    path: &str,
) -> Result<Option<Vec<&'a str>>, PermissionFailure> {
    optional_array(value, key, path)?
        .map(|values| {
            values
                .iter()
                .enumerate()
                .map(|(index, value)| {
                    text(value).ok_or_else(|| {
                        failure(
                            &child_pointer(&child_pointer(path, key), &index.to_string()),
                            "AttributeType",
                            "expected string",
                        )
                    })
                })
                .collect()
        })
        .transpose()
}

fn unique_values<T: Ord>(values: &[T], path: &str) -> Result<(), PermissionFailure> {
    let mut seen = BTreeSet::new();
    if values.iter().all(|value| seen.insert(value)) {
        Ok(())
    } else {
        Err(failure(path, "DuplicateName", "duplicate array member"))
    }
}

fn length_range(
    value: &ExactJson,
    path: &str,
    minimum: &str,
    maximum: &str,
) -> Result<(), PermissionFailure> {
    let minimum = optional_natural(value, minimum, path)?;
    let maximum = optional_natural(value, maximum, path)?;
    if matches!((minimum, maximum), (Some(minimum), Some(maximum)) if minimum > maximum) {
        return Err(failure(
            path,
            "InvalidConstraintRange",
            "minimum exceeds maximum",
        ));
    }
    Ok(())
}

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

fn record_rule_defined(
    profile: &necoherence::semantic_types::VersionedSemanticProfile,
    key: &str,
) -> bool {
    matches!(key, "any" | "tid" | "nsid")
        || key.strip_prefix("literal:").is_some_and(|value| {
            profile
                .format_bindings
                .iter()
                .find(|binding| binding.name == "record-key")
                .is_some_and(|binding| {
                    necoherence::semantic_validation::recognize_format(
                        &binding.rule,
                        profile.grapheme_rules.as_ref(),
                        value,
                    )
                })
        })
}

fn validate_schema(
    value: &ExactJson,
    path: &str,
    context: SchemaContext,
    profile: &necoherence::semantic_types::VersionedSemanticProfile,
) -> Result<(), PermissionFailure> {
    schema_metadata(value, path)?;
    let kind = required_text(value, "type", path)?;
    if !matches!(
        kind,
        "boolean"
            | "integer"
            | "string"
            | "bytes"
            | "cid-link"
            | "blob"
            | "object"
            | "params"
            | "array"
            | "ref"
            | "union"
            | "unknown"
            | "token"
            | "record"
            | "query"
            | "procedure"
            | "subscription"
            | "permission-set"
            | "permission"
    ) {
        return Err(failure(&child_pointer(path, "type"), "UnknownType", kind));
    }
    let allowed = match context {
        SchemaContext::Definition => {
            !matches!(kind, "params" | "permission" | "unknown" | "ref" | "union")
        }
        SchemaContext::Params => kind == "params",
        SchemaContext::ParamField => matches!(kind, "boolean" | "integer" | "string" | "array"),
        SchemaContext::ParamItem => matches!(kind, "boolean" | "integer" | "string"),
        SchemaContext::Body => matches!(kind, "object" | "ref" | "union"),
        SchemaContext::Message => kind == "union",
        SchemaContext::Record => kind == "object",
        SchemaContext::Field | SchemaContext::Item => matches!(
            kind,
            "boolean"
                | "integer"
                | "string"
                | "bytes"
                | "cid-link"
                | "blob"
                | "array"
                | "ref"
                | "union"
                | "unknown"
        ),
    };
    if !allowed {
        return Err(failure(
            &child_pointer(path, "type"),
            "TypeContext",
            "type is outside its schema context",
        ));
    }
    if matches!(kind, "boolean" | "integer" | "string")
        && member(value, "const").is_some()
        && member(value, "default").is_some()
    {
        return Err(failure(
            &child_pointer(path, "default"),
            "ExclusiveAttributes",
            "const and default coexist",
        ));
    }
    match kind {
        "boolean" => {
            optional_bool(value, "const", path)?;
            optional_bool(value, "default", path)?;
        }
        "integer" => {
            let minimum = optional_integer(value, "minimum", path)?;
            let maximum = optional_integer(value, "maximum", path)?;
            if matches!((minimum, maximum), (Some(minimum), Some(maximum)) if minimum > maximum) {
                return Err(failure(
                    path,
                    "InvalidConstraintRange",
                    "minimum exceeds maximum",
                ));
            }
            let enumeration = optional_array(value, "enum", path)?
                .map(|values| {
                    values
                        .iter()
                        .enumerate()
                        .map(|(index, value)| match value {
                            ExactJson::Int(value) => Ok(value),
                            _ => Err(failure(
                                &child_pointer(&child_pointer(path, "enum"), &index.to_string()),
                                "AttributeType",
                                "expected integer",
                            )),
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            if let Some(values) = &enumeration {
                unique_values(values, &child_pointer(path, "enum"))?;
            }
            for key in ["const", "default"] {
                if let Some(number) = optional_integer(value, key, path)? {
                    if minimum.is_some_and(|minimum| number < minimum)
                        || maximum.is_some_and(|maximum| number > maximum)
                        || enumeration
                            .as_ref()
                            .is_some_and(|values| !values.contains(&number))
                    {
                        return Err(failure(
                            &child_pointer(path, key),
                            "InvalidDefault",
                            "value violates integer constraints",
                        ));
                    }
                }
            }
        }
        "string" => {
            length_range(value, path, "minLength", "maxLength")?;
            length_range(value, path, "minGraphemes", "maxGraphemes")?;
            let format = optional_text(value, "format", path)?;
            let enumeration = optional_strings(value, "enum", path)?;
            if let Some(values) = &enumeration {
                unique_values(values, &child_pointer(path, "enum"))?;
            }
            optional_strings(value, "knownValues", path)?;
            for key in ["const", "default"] {
                if let Some(string) = optional_text(value, key, path)? {
                    let size = rt::Natural::from(string.len());
                    if optional_natural(value, "minLength", path)?
                        .is_some_and(|minimum| size < minimum)
                        || optional_natural(value, "maxLength", path)?
                            .is_some_and(|maximum| size > maximum)
                        || enumeration
                            .as_ref()
                            .is_some_and(|values| !values.contains(&string))
                    {
                        return Err(failure(
                            &child_pointer(path, key),
                            "InvalidDefault",
                            "value violates string constraints",
                        ));
                    }
                    let context = crate::initialize_lexicon()
                        .map_err(|cause| failure_with_source(path, "profile", cause))?;
                    if format.and_then(|name| adapter::recognize_format(context, name, string))
                        == Some(false)
                    {
                        return Err(failure(
                            &child_pointer(path, key),
                            "InvalidDefault",
                            "value violates string format",
                        ));
                    }
                    if member(value, "minGraphemes").is_some()
                        || member(value, "maxGraphemes").is_some()
                    {
                        let count = rt::Natural::from(
                            adapter::grapheme_count(context, string)
                                .map_err(|cause| failure_with_source(path, "profile", cause))?,
                        );
                        if optional_natural(value, "minGraphemes", path)?
                            .is_some_and(|minimum| count < minimum)
                            || optional_natural(value, "maxGraphemes", path)?
                                .is_some_and(|maximum| count > maximum)
                        {
                            return Err(failure(
                                &child_pointer(path, key),
                                "InvalidDefault",
                                "value violates grapheme constraints",
                            ));
                        }
                    }
                }
            }
        }
        "bytes" => length_range(value, path, "minLength", "maxLength")?,
        "cid-link" | "unknown" | "token" => {}
        "blob" => {
            optional_natural(value, "maxSize", path)?;
            if optional_strings(value, "accept", path)?
                .is_some_and(|patterns| patterns.iter().any(|pattern| !valid_mime_pattern(pattern)))
            {
                return Err(failure(
                    &child_pointer(path, "accept"),
                    "InvalidConstraintRange",
                    "invalid MIME pattern",
                ));
            }
        }
        "object" | "params" => {
            let pointer = child_pointer(path, "properties");
            let properties = match member(value, "properties").ok_or_else(|| {
                failure(
                    &pointer,
                    "MissingRequiredAttribute",
                    "properties is required",
                )
            })? {
                ExactJson::Obj(fields) => fields,
                _ => return Err(failure(&pointer, "AttributeType", "expected object")),
            };
            let required_names = optional_strings(value, "required", path)?.unwrap_or_default();
            let nullable_names = optional_strings(value, "nullable", path)?.unwrap_or_default();
            if kind == "params" && member(value, "nullable").is_some() {
                return Err(failure(
                    &child_pointer(path, "nullable"),
                    "TypeContext",
                    "params has nullable",
                ));
            }
            for (key, names) in [("required", required_names), ("nullable", nullable_names)] {
                unique_values(&names, &child_pointer(path, key))?;
                for name in names {
                    if !properties.iter().any(|(key, _)| key == name) {
                        return Err(failure(&child_pointer(path, key), "PresenceName", name));
                    }
                }
            }
            for (name, schema) in properties {
                validate_schema(
                    schema,
                    &child_pointer(&pointer, name),
                    if kind == "params" {
                        SchemaContext::ParamField
                    } else {
                        SchemaContext::Field
                    },
                    profile,
                )?;
            }
        }
        "array" => {
            length_range(value, path, "minLength", "maxLength")?;
            validate_schema(
                required(value, "items", path)?,
                &child_pointer(path, "items"),
                if matches!(context, SchemaContext::ParamField) {
                    SchemaContext::ParamItem
                } else {
                    SchemaContext::Item
                },
                profile,
            )?;
        }
        "ref" => {
            required_text(value, "ref", path)?;
        }
        "union" => {
            let refs = optional_strings(value, "refs", path)?.ok_or_else(|| {
                failure(
                    &child_pointer(path, "refs"),
                    "MissingAttribute",
                    "missing refs",
                )
            })?;
            unique_values(&refs, &child_pointer(path, "refs"))?;
            if optional_bool(value, "closed", path)? == Some(true) && refs.is_empty() {
                return Err(failure(
                    &child_pointer(path, "refs"),
                    "EmptyClosedUnion",
                    "empty closed union",
                ));
            }
        }
        "record" => {
            let key = required_text(value, "key", path)?;
            if !record_rule_defined(profile, key) {
                return Err(failure(
                    &child_pointer(path, "key"),
                    "InvalidRecordKey",
                    key,
                ));
            }
            validate_schema(
                required(value, "record", path)?,
                &child_pointer(path, "record"),
                SchemaContext::Record,
                profile,
            )?;
        }
        "query" | "procedure" | "subscription" => {
            if let Some(params) = member(value, "parameters") {
                validate_schema(
                    params,
                    &child_pointer(path, "parameters"),
                    SchemaContext::Params,
                    profile,
                )?;
            }
            for (key, invalid) in [
                ("input", kind != "procedure"),
                ("output", kind == "subscription"),
                ("message", kind != "subscription"),
            ] {
                if invalid && member(value, key).is_some() {
                    return Err(failure(
                        &child_pointer(path, key),
                        "TypeContext",
                        "body is outside its operation context",
                    ));
                }
            }
            for key in ["input", "output", "message"] {
                if let Some(body) = member(value, key) {
                    let pointer = child_pointer(path, key);
                    metadata(body, &pointer)?;
                    if key != "message" && required_text(body, "encoding", &pointer)?.is_empty() {
                        return Err(failure(
                            &child_pointer(&pointer, "encoding"),
                            "InvalidConstraintRange",
                            "empty encoding",
                        ));
                    }
                    if let Some(schema) = member(body, "schema") {
                        validate_schema(
                            schema,
                            &child_pointer(&pointer, "schema"),
                            if key == "message" {
                                SchemaContext::Message
                            } else {
                                SchemaContext::Body
                            },
                            profile,
                        )?;
                    } else if key == "message" {
                        return Err(failure(
                            &child_pointer(&pointer, "schema"),
                            "MissingAttribute",
                            "missing message schema",
                        ));
                    }
                }
            }
            if kind == "subscription" {
                required(value, "message", path)?;
            }
            if let Some(errors) = optional_array(value, "errors", path)? {
                let mut names = BTreeSet::new();
                for (index, error) in errors.iter().enumerate() {
                    let pointer = child_pointer(&child_pointer(path, "errors"), &index.to_string());
                    metadata(error, &pointer)?;
                    let name = required_text(error, "name", &pointer)?;
                    if name.is_empty()
                        || name.chars().any(char::is_whitespace)
                        || !names.insert(name)
                    {
                        return Err(failure(
                            &child_pointer(&pointer, "name"),
                            "DuplicateName",
                            "invalid or duplicate error name",
                        ));
                    }
                }
            }
        }
        _ => {
            return Err(failure(
                &child_pointer(path, "type"),
                "TypeContext",
                "permission requires permission-set",
            ))
        }
    }
    Ok(())
}

pub fn generated_permission_set(
    set: &adapter::PermissionSet,
) -> Result<PermissionSet, PermissionFailure> {
    let permissions = set
        .permissions
        .iter()
        .enumerate()
        .map(|(index, permission)| {
            decode_generated_exact_json(&permission.declaration).map_err(|mut failure| {
                failure.pointer = format!("/permissions/{index}/declaration{}", failure.pointer);
                failure
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PermissionSet {
        identity: set.identity.clone(),
        permissions,
    })
}

fn decode_generated_exact_json_at(
    value: &ExactJson,
    path: &str,
) -> Result<ExactJson, PermissionFailure> {
    let ExactJson::Obj(members) = value else {
        return Err(failure(path, "exact_json", "expected exact JSON object"));
    };
    let mut keys = BTreeSet::new();
    for (k, _) in members {
        if !keys.insert(k.as_str()) {
            return Err(failure(path, "exact_json", "duplicate member"));
        }
    }
    let kind = members
        .iter()
        .find(|(k, _)| k == "kind")
        .and_then(|(_, v)| text(v))
        .ok_or_else(|| failure(path, "exact_json", "missing kind"))?;
    let payload = members.iter().find(|(k, _)| k == "value").map(|(_, v)| v);
    let unexpected_fields = members.iter().any(|(k, _)| k != "kind" && k != "value");
    if unexpected_fields {
        return Err(failure(path, "exact_json", "unknown field"));
    }
    match kind {
        "null" => {
            if payload.is_some() {
                return Err(failure(path, "exact_json", "unknown field"));
            }
            Ok(ExactJson::Null)
        }
        "boolean" => match payload {
            Some(ExactJson::Bool(b)) => Ok(ExactJson::Bool(*b)),
            _ => Err(failure(path, "exact_json", "expected boolean value")),
        },
        "integer" => {
            let Some(ExactJson::Str(spelling)) = payload else {
                return Err(failure(path, "exact_json", "expected integer string"));
            };
            let decoded = rt::decode_json(spelling).map_err(|cause| PermissionFailure {
                pointer: path.to_owned(),
                condition: "exact_json",
                observed: cause.to_string(),
                cause: Some(Box::new(cause)),
            })?;
            match &decoded {
                ExactJson::Int(number) if number.to_string() == *spelling => {
                    Ok(ExactJson::Int(number.clone()))
                }
                _ => Err(failure(
                    path,
                    "number_domain",
                    "integer requires normalized integer spelling",
                )),
            }
        }
        "decimal" => {
            let Some(ExactJson::Str(spelling)) = payload else {
                return Err(failure(path, "exact_json", "expected decimal string"));
            };
            let decoded = rt::decode_json(spelling).map_err(|cause| PermissionFailure {
                pointer: path.to_owned(),
                condition: "exact_json",
                observed: cause.to_string(),
                cause: Some(Box::new(cause)),
            })?;
            match &decoded {
                ExactJson::Dec(number) => Ok(ExactJson::Dec(number.clone())),
                _ => Err(failure(
                    path,
                    "number_domain",
                    "decimal requires decimal spelling",
                )),
            }
        }
        "string" => match payload {
            Some(ExactJson::Str(s)) => Ok(ExactJson::Str(s.clone())),
            _ => Err(failure(path, "exact_json", "expected string value")),
        },
        "array" => {
            let Some(ExactJson::Arr(values)) = payload else {
                return Err(failure(path, "exact_json", "expected array value"));
            };
            let items = values
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    decode_generated_exact_json_at(item, &child_pointer(path, &index.to_string()))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(ExactJson::Arr(items))
        }
        "object" => {
            let Some(ExactJson::Arr(values)) = payload else {
                return Err(failure(path, "exact_json", "expected object member array"));
            };
            let mut member_keys = BTreeSet::new();
            let mut fields = Vec::with_capacity(values.len());
            for entry in values {
                let ExactJson::Obj(entry_members) = entry else {
                    return Err(failure(path, "exact_json", "expected object member"));
                };
                if entry_members
                    .iter()
                    .any(|(k, _)| k != "key" && k != "value")
                {
                    return Err(failure(path, "exact_json", "unknown member field"));
                }
                let key = entry_members
                    .iter()
                    .find(|(k, _)| k == "key")
                    .and_then(|(_, v)| text(v))
                    .ok_or_else(|| failure(path, "exact_json", "missing member key"))?;
                let val = entry_members
                    .iter()
                    .find(|(k, _)| k == "value")
                    .map(|(_, v)| v)
                    .ok_or_else(|| failure(path, "exact_json", "missing member value"))?;
                let pointer = child_pointer(path, key);
                if !member_keys.insert(key.to_owned()) {
                    return Err(failure(
                        &pointer,
                        "duplicate_key",
                        "duplicate exact JSON object member",
                    ));
                }
                fields.push((
                    key.to_owned(),
                    decode_generated_exact_json_at(val, &pointer)?,
                ));
            }
            Ok(ExactJson::Obj(fields))
        }
        _ => Err(failure(path, "exact_json", "unsupported kind")),
    }
}

pub fn decode_generated_exact_json(value: &ExactJson) -> Result<ExactJson, PermissionFailure> {
    decode_generated_exact_json_at(value, "")
}

pub fn interpret_permission(
    permission: &ExactJson,
    context: &IncludeContext,
) -> PermissionInterpretation {
    interpret_permission_in(PermissionDomain::PermissionSet, permission, context)
}

pub fn interpret_permission_in(
    domain: PermissionDomain,
    permission: &ExactJson,
    context: &IncludeContext,
) -> PermissionInterpretation {
    let mut result = PermissionInterpretation {
        status: InterpretationStatus::Ignored,
        reason: PermissionReason::Invalid(
            "permission must be an object with type=permission".to_owned(),
        ),
        declaration: permission.clone(),
        unknown: BTreeMap::new(),
        understood: None,
    };
    if domain == PermissionDomain::DeclaredData {
        result.status = InterpretationStatus::DeclaredData;
        result.reason = PermissionReason::OutsideGrammar;
        return result;
    }
    if member(permission, "type").and_then(text) != Some("permission") {
        return result;
    }
    let resource = member(permission, "resource").and_then(text).unwrap_or("");
    let known: &[&str] = match resource {
        "repo" => &["type", "description", "resource", "collection", "action"],
        "rpc" => &[
            "type",
            "description",
            "resource",
            "lxm",
            "aud",
            "inheritAud",
        ],
        other => {
            result.reason = PermissionReason::UnsupportedResource(other.to_owned());
            if let ExactJson::Obj(fields) = permission {
                result.unknown.extend(fields.iter().cloned());
            }
            return result;
        }
    };
    if let ExactJson::Obj(fields) = permission {
        result.unknown.extend(
            fields
                .iter()
                .filter(|(name, _)| !known.contains(&name.as_str()))
                .cloned(),
        );
    }
    if !result.unknown.is_empty() {
        result.status = InterpretationStatus::Pending;
        result.reason = PermissionReason::UnknownFields(result.unknown.keys().cloned().collect());
        return result;
    }
    let interpreted = (|| -> Result<UnderstoodPermission, String> {
        if member(permission, "description").is_some_and(|value| text(value).is_none()) {
            return Err("description must be string".to_owned());
        }
        if resource == "repo" {
            let collections = names(permission, "collection", domain)?;
            let actions = match member(permission, "action") {
                None => vec![RepoAction::Create, RepoAction::Update, RepoAction::Delete],
                Some(_) => strings(permission, "action")?
                    .into_iter()
                    .map(|action| match action.as_str() {
                        "create" => Ok(RepoAction::Create),
                        "update" => Ok(RepoAction::Update),
                        "delete" => Ok(RepoAction::Delete),
                        _ => Err(format!("unknown repo action {action}")),
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            };
            return Ok(UnderstoodPermission::Repo {
                collections,
                actions,
            });
        }
        let methods = names(permission, "lxm", domain)?;
        let inherit = match member(permission, "inheritAud") {
            None => false,
            Some(ExactJson::Bool(value)) => *value,
            _ => return Err("inheritAud must be boolean".to_owned()),
        };
        if domain == PermissionDomain::Granular && member(permission, "inheritAud").is_some() {
            return Err("inheritAud belongs to permission sets".to_owned());
        }
        let audience = if inherit {
            if member(permission, "aud").is_some() {
                return Err("aud and inheritAud=true coexist".to_owned());
            }
            match context {
                IncludeContext::Resolved { audience: None } => {
                    return Err("include has no audience to inherit".to_owned())
                }
                IncludeContext::Resolved {
                    audience: Some(audience),
                } if !service_audience(audience) && audience != "*" => {
                    return Err("include audience must be a DID service reference".to_owned());
                }
                _ => Audience::Inherit,
            }
        } else {
            match member(permission, "aud").and_then(text) {
                Some("*") => Audience::Any,
                Some(audience) if domain == PermissionDomain::Granular && service_audience(audience) => Audience::Service(audience.to_owned()),
                _ => return Err("rpc audience must be wildcard in a set or DID service reference in a granular permission".to_owned()),
            }
        };
        if methods.iter().any(|method| method == "*") && audience == Audience::Any {
            return Err("lxm and aud cannot both be wildcard".to_owned());
        }
        Ok(UnderstoodPermission::Rpc { methods, audience })
    })();
    match interpreted {
        Ok(value) => {
            result.status = InterpretationStatus::Understood;
            result.reason = PermissionReason::KnownResource;
            result.understood = Some(value);
        }
        Err(reason) => result.reason = PermissionReason::Invalid(reason),
    }
    result
}

fn strings(permission: &ExactJson, field: &str) -> Result<Vec<String>, String> {
    let values = match member(permission, field) {
        Some(ExactJson::Arr(values)) => values,
        _ => return Err(format!("{field} must be an array")),
    };
    if values.is_empty() && field != "action" {
        return Err(format!("{field} must be nonempty"));
    }
    let mut result = Vec::new();
    let mut unique = BTreeSet::new();
    for value in values {
        let value = text(value).ok_or_else(|| format!("{field} contains a non-string"))?;
        if !unique.insert(value) {
            if field == "lxm" {
                continue;
            }
            return Err(format!("{field} contains a duplicate"));
        }
        result.push(value.to_owned());
    }
    result.sort();
    Ok(result)
}

fn names(
    permission: &ExactJson,
    field: &str,
    domain: PermissionDomain,
) -> Result<Vec<String>, String> {
    let values = strings(permission, field)?;
    if values
        .iter()
        .any(|value| !valid_nsid(value) && !(domain == PermissionDomain::Granular && value == "*"))
    {
        return Err(format!(
            "{field} requires NSIDs; a full wildcard is limited to granular permissions"
        ));
    }
    Ok(values)
}

fn valid_nsid(value: &str) -> bool {
    let parts: Vec<_> = value.split('.').collect();
    if value.len() > 317 || parts.len() < 3 {
        return false;
    }
    let Some((name, authority)) = parts.split_last() else {
        return false;
    };
    authority.join(".").len() <= 253
        && authority
            .first()
            .and_then(|part| part.as_bytes().first())
            .is_some_and(u8::is_ascii_alphabetic)
        && authority.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && !name.is_empty()
        && name.len() <= 63
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn service_audience(value: &str) -> bool {
    let Some((did, fragment)) = value.split_once('#') else {
        return false;
    };
    if did.len() > 2048 || !did.is_ascii() || !fragment.is_ascii() || fragment.is_empty() {
        return false;
    }
    let Some((method, identifier)) = did
        .strip_prefix("did:")
        .and_then(|value| value.split_once(':'))
    else {
        return false;
    };
    if method.is_empty() || !method.bytes().all(|byte| byte.is_ascii_lowercase()) {
        return false;
    }
    if identifier.is_empty()
        || !percent_encoded_component(identifier, b"._:-")
        || identifier.ends_with([':', '%'])
    {
        return false;
    }
    percent_encoded_component(fragment, b"-._~!$&'()*+,;=:@/?")
}

fn percent_encoded_component(value: &str, allowed: &[u8]) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            if !bytes.get(index + 1).is_some_and(u8::is_ascii_hexdigit)
                || !bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit)
            {
                return false;
            }
            index += 3;
        } else if byte.is_ascii_alphanumeric() || allowed.contains(&byte) {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

pub fn namespace_authority(set_nsid: &str, resource_nsid: &str) -> bool {
    if !valid_nsid(set_nsid) || !valid_nsid(resource_nsid) {
        return false;
    }
    let set: Vec<_> = set_nsid.split('.').collect();
    let resource: Vec<_> = resource_nsid.split('.').collect();
    let Some((_, group)) = set.split_last() else {
        return false;
    };
    resource.len() > group.len() && resource.get(..group.len()) == Some(group)
}

pub fn authorize_permission(
    set_nsid: &str,
    permission: &ExactJson,
    request: &PermissionRequest,
    context: &IncludeContext,
) -> Authorization {
    let interpretation = interpret_permission(permission, context);
    if interpretation.status != InterpretationStatus::Understood {
        return Authorization::Denied;
    }
    match (interpretation.understood, request) {
        (
            Some(UnderstoodPermission::Repo {
                collections,
                actions,
            }),
            PermissionRequest::Repo { collection, action },
        ) => {
            if namespace_authority(set_nsid, collection)
                && collections.contains(collection)
                && actions.contains(action)
            {
                Authorization::Allowed
            } else {
                Authorization::Denied
            }
        }
        (
            Some(UnderstoodPermission::Rpc { methods, audience }),
            PermissionRequest::Rpc { lxm, aud },
        ) => {
            if !namespace_authority(set_nsid, lxm)
                || !methods.contains(lxm)
                || !service_audience(aud)
            {
                return Authorization::Denied;
            }
            match audience {
                Audience::Any => Authorization::Allowed,
                Audience::Service(service) => {
                    if service == *aud {
                        Authorization::Allowed
                    } else {
                        Authorization::Denied
                    }
                }
                Audience::Inherit => match context {
                    IncludeContext::Unavailable => Authorization::Unresolved,
                    IncludeContext::Resolved {
                        audience: Some(service),
                    } if service == aud || service == "*" => Authorization::Allowed,
                    _ => Authorization::Denied,
                },
            }
        }
        _ => Authorization::Denied,
    }
}

pub fn authorize_permission_set(
    set: &PermissionSet,
    request: &PermissionRequest,
    context: &IncludeContext,
) -> Authorization {
    let mut unresolved = false;
    for permission in &set.permissions {
        match authorize_permission(&set.identity, permission, request, context) {
            Authorization::Allowed => return Authorization::Allowed,
            Authorization::Unresolved => unresolved = true,
            Authorization::Denied => {}
        }
    }
    if unresolved {
        Authorization::Unresolved
    } else {
        Authorization::Denied
    }
}

pub fn authorize_generated_permission_set(
    set: &adapter::PermissionSet,
    request: &PermissionRequest,
    context: &IncludeContext,
) -> Result<Authorization, PermissionFailure> {
    let set = generated_permission_set(set)?;
    Ok(authorize_permission_set(&set, request, context))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exact(value: serde_json::Value) -> ExactJson {
        rt::decode_json(&value.to_string()).unwrap()
    }
    fn repo(collection: &str, action: RepoAction) -> PermissionRequest {
        PermissionRequest::Repo {
            collection: collection.to_owned(),
            action,
        }
    }
    fn rpc(lxm: &str, aud: &str) -> PermissionRequest {
        PermissionRequest::Rpc {
            lxm: lxm.to_owned(),
            aud: aud.to_owned(),
        }
    }

    fn exact_wire(value: &ExactJson) -> serde_json::Value {
        match value {
            ExactJson::Null => json!({"kind":"null"}),
            ExactJson::Bool(value) => json!({"kind":"boolean", "value":value}),
            ExactJson::Int(value) => json!({"kind":"integer", "value":value.to_string()}),
            ExactJson::Dec(value) => json!({"kind":"decimal", "value":value}),
            ExactJson::Str(value) => json!({"kind":"string", "value":value}),
            ExactJson::Arr(values) => {
                json!({"kind":"array", "value":values.iter().map(exact_wire).collect::<Vec<_>>()})
            }
            ExactJson::Obj(fields) => {
                json!({"kind":"object", "value":fields.iter().map(|(key, value)| json!({"key":key, "value":exact_wire(value)})).collect::<Vec<_>>()})
            }
        }
    }

    #[test]
    fn at_mime_and_record_rules_preserve_schema_predicates() {
        for pattern in [
            "*",
            "*/*",
            "image/*",
            "image/png",
            "application/vnd.test+json",
        ] {
            assert!(valid_mime_pattern(pattern), "{pattern}");
        }
        for pattern in [
            "",
            "image",
            "*/png",
            "image/",
            "/png",
            "image/p ng",
            "image/png/extra",
        ] {
            assert!(!valid_mime_pattern(pattern), "{pattern}");
        }
        let context = crate::initialize_lexicon().unwrap();
        let mut profile = context.graph().profile().clone();
        for key in ["any", "tid", "nsid", "literal:self"] {
            assert!(record_rule_defined(&profile, key), "{key}");
        }
        for key in [
            "unknown",
            "literal:",
            "literal:.",
            "literal:..",
            "literal:bad/key",
        ] {
            assert!(!record_rule_defined(&profile, key), "{key}");
        }
        profile
            .format_bindings
            .retain(|binding| binding.name != "record-key");
        assert!(!record_rule_defined(&profile, "literal:self"));
        assert!(record_rule_defined(&profile, "any"));
    }

    #[test]
    fn natural_constraints_preserve_exact_large_integers() {
        let value = rt::decode_json(r#"{"size":900719925474099312345678901234567890}"#).unwrap();
        assert_eq!(
            optional_natural(&value, "size", "")
                .unwrap()
                .unwrap()
                .to_string(),
            "900719925474099312345678901234567890"
        );
        let value = rt::decode_json(r#"{"size":-1}"#).unwrap();
        assert_eq!(
            optional_natural(&value, "size", "").unwrap_err().condition,
            "InvalidConstraintRange"
        );
        let value = rt::decode_json(r#"{"size":1.25}"#).unwrap();
        assert_eq!(
            optional_natural(&value, "size", "").unwrap_err().condition,
            "AttributeType"
        );
    }

    #[test]
    fn generated_exact_json_restores_every_kind_and_preserves_unknown_numbers() {
        let wire = exact(json!({"kind":"object","value":[
            {"key":"null","value":{"kind":"null"}},
            {"key":"boolean","value":{"kind":"boolean","value":true}},
            {"key":"integer","value":{"kind":"integer","value":"900719925474099312345678901234567890"}},
            {"key":"decimal","value":{"kind":"decimal","value":"1.25"}},
            {"key":"string","value":{"kind":"string","value":"exact"}},
            {"key":"array","value":{"kind":"array","value":[{"kind":"string","value":"duplicate"},{"kind":"string","value":"duplicate"}]}}
        ]}));
        let native = decode_generated_exact_json(&wire).unwrap();
        assert_eq!(exact(exact_wire(&native)), wire);
        for wire in [
            json!({"kind":"integer","value":"01"}),
            json!({"kind":"integer","value":"1.0"}),
            json!({"kind":"decimal","value":"1"}),
            json!({"kind":"decimal","value":"NaN"}),
            json!({"kind":"object","value":[{"key":"x","value":{"kind":"null"}},{"key":"x","value":{"kind":"null"}}]}),
            json!({"kind":"null","future":true}),
            json!({"type":"permission","resource":"repo"}),
        ] {
            assert!(decode_generated_exact_json(&exact(wire)).is_err());
        }
        let declaration =
            exact(json!({"type":"permission","resource":"repo","collection":["app.example.post"]}));
        let mut fields = match &declaration {
            ExactJson::Obj(fields) => fields.clone(),
            _ => unreachable!(),
        };
        fields.push(("future".into(), native.clone()));
        let native_declaration = ExactJson::Obj(fields);
        let generated = adapter::permission_set_from_value(&exact(json!({
            "identity":"app.example.authFull","marker_type":"marker","permissions":[{
                "status":"pending","reason":{"reason":"unknown-fields","detail":["future"]},
                "declaration":exact_wire(&native_declaration),"unknown":{"future":exact_wire(&native)},"understood":null
            }]
        }))).unwrap();
        let set = generated_permission_set(&generated).unwrap();
        let interpretation =
            interpret_permission(&set.permissions[0], &IncludeContext::Unavailable);
        assert_eq!(interpretation.status, InterpretationStatus::Pending);
        assert_eq!(interpretation.declaration, native_declaration);
        assert_eq!(interpretation.unknown["future"], native);
    }

    #[test]
    fn generated_auth_create_posts_authorizes_native_permissions() {
        let generated = adapter::permission_set_from_value(&exact(json!({
            "identity":"app.bsky.authCreatePosts","marker_type":"app.bsky.authCreatePosts@/defs/main",
            "permissions":[
                {"status":"understood","reason":{"reason":"known-resource"},"unknown":{},"understood":null,
                    "declaration":{"kind":"object","value":[
                        {"key":"type","value":{"kind":"string","value":"permission"}},
                        {"key":"resource","value":{"kind":"string","value":"rpc"}},
                        {"key":"inheritAud","value":{"kind":"boolean","value":true}},
                        {"key":"lxm","value":{"kind":"array","value":[
                            {"kind":"string","value":"app.bsky.video.uploadVideo"},
                            {"kind":"string","value":"app.bsky.video.getJobStatus"},
                            {"kind":"string","value":"app.bsky.video.getUploadLimits"}
                        ]}}
                    ]}},
                {"status":"understood","reason":{"reason":"known-resource"},"unknown":{},"understood":null,
                    "declaration":{"kind":"object","value":[
                        {"key":"type","value":{"kind":"string","value":"permission"}},
                        {"key":"resource","value":{"kind":"string","value":"repo"}},
                        {"key":"action","value":{"kind":"array","value":[{"kind":"string","value":"create"}]}},
                        {"key":"collection","value":{"kind":"array","value":[
                            {"kind":"string","value":"app.bsky.feed.post"},
                            {"kind":"string","value":"app.bsky.feed.postgate"},
                            {"kind":"string","value":"app.bsky.feed.threadgate"}
                        ]}}
                    ]}}
            ]
        }))).unwrap();
        let context = IncludeContext::Resolved {
            audience: Some("did:web:video.bsky.app#bsky_video".into()),
        };
        assert_eq!(
            authorize_generated_permission_set(
                &generated,
                &repo("app.bsky.feed.post", RepoAction::Create),
                &context
            )
            .unwrap(),
            Authorization::Allowed
        );
        assert_eq!(
            authorize_generated_permission_set(
                &generated,
                &repo("app.bsky.feed.post", RepoAction::Update),
                &context
            )
            .unwrap(),
            Authorization::Denied
        );
        assert_eq!(
            authorize_generated_permission_set(
                &generated,
                &rpc(
                    "app.bsky.video.uploadVideo",
                    "did:web:video.bsky.app#bsky_video"
                ),
                &context
            )
            .unwrap(),
            Authorization::Allowed
        );
        assert_eq!(
            authorize_generated_permission_set(
                &generated,
                &rpc(
                    "app.bsky.video.uploadVideo",
                    "did:web:video.bsky.app#bsky_video"
                ),
                &IncludeContext::Unavailable
            )
            .unwrap(),
            Authorization::Unresolved
        );
    }

    #[test]
    fn permission_description_is_metadata_and_unknown_fields_remain_pending() {
        for resource in ["repo", "rpc"] {
            let mut permission = json!({"type":"permission","resource":resource,"description":"Displayed explanation"});
            if resource == "repo" {
                permission["collection"] = json!(["app.example.post"]);
            } else {
                permission["lxm"] = json!(["app.example.getPost"]);
                permission["aud"] = json!("*");
            }
            let native = exact(permission.clone());
            let interpretation = interpret_permission(&native, &IncludeContext::Unavailable);
            assert_eq!(interpretation.status, InterpretationStatus::Understood);
            assert!(interpretation.unknown.is_empty());
            assert_eq!(interpretation.declaration, native);
            permission["future"] = json!(false);
            let pending =
                interpret_permission(&exact(permission.clone()), &IncludeContext::Unavailable);
            assert_eq!(pending.status, InterpretationStatus::Pending);
            assert_eq!(pending.unknown.len(), 1);
            permission.as_object_mut().unwrap().remove("future");
            permission["description"] = json!(7);
            assert_eq!(
                interpret_permission(&exact(permission), &IncludeContext::Unavailable).status,
                InterpretationStatus::Ignored
            );
        }
    }

    #[test]
    fn permission_service_audience_uses_did_and_uri_fragment_grammar() {
        let permission = exact(
            json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"inheritAud":true}),
        );
        for aud in [
            "did:METHOD:value#svc",
            "did:m123:value#svc",
            "did:1m:value#svc",
            "did:method:#svc",
            "did:method:value:#svc",
            "did:method:value%#svc",
            "did:method:value/path#svc",
            "did:method:value?query#svc",
            "did:method:value#svc#other",
            "did:method:value#svc%",
            "did:method:value#svc%Q0",
            "did:method:value#svc space",
            "did:method:value",
            "did:method:value#",
        ] {
            assert!(!service_audience(aud), "{aud}");
            let context = IncludeContext::Resolved {
                audience: Some(aud.into()),
            };
            assert_eq!(
                interpret_permission(&permission, &context).status,
                InterpretationStatus::Ignored,
                "{aud}"
            );
            assert_eq!(
                authorize_permission(
                    "app.example.authFull",
                    &permission,
                    &rpc("app.example.getPost", aud),
                    &context
                ),
                Authorization::Denied,
                "{aud}"
            );
            let granular = exact(
                json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":aud}),
            );
            assert_eq!(
                interpret_permission_in(
                    PermissionDomain::Granular,
                    &granular,
                    &IncludeContext::Unavailable
                )
                .status,
                InterpretationStatus::Ignored,
                "{aud}"
            );
        }
        for aud in [
            "did:web:api.example.com#svc",
            "did:m:v#custom_service",
            "did:method::::val#a/b?c:%23",
            "did:method:val%2A#svc",
            "did:method:-:_:.[x]#svc",
        ] {
            let expected = !aud.contains('[');
            assert_eq!(service_audience(aud), expected, "{aud}");
            if expected {
                let context = IncludeContext::Resolved {
                    audience: Some(aud.into()),
                };
                assert_eq!(
                    authorize_permission(
                        "app.example.authFull",
                        &permission,
                        &rpc("app.example.getPost", aud),
                        &context
                    ),
                    Authorization::Allowed
                );
            }
        }
        let maximal = format!("did:m:{}#svc", "a".repeat(2042));
        assert!(service_audience(&maximal));
        assert!(!service_audience(&format!(
            "did:m:{}#svc",
            "a".repeat(2043)
        )));
    }

    #[test]
    fn permission_public_paths_reject_malformed_did_identifier_percent_encoding() {
        let inherit = exact(
            json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"inheritAud":true}),
        );
        let wildcard = exact(
            json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":"*"}),
        );
        for aud in ["did:method:val%GG#svc", "did:method:val%2#svc"] {
            let context = IncludeContext::Resolved {
                audience: Some(aud.into()),
            };
            let request = rpc("app.example.getPost", aud);
            assert_eq!(
                interpret_permission(&inherit, &context).status,
                InterpretationStatus::Ignored,
                "{aud}"
            );
            assert_eq!(
                authorize_permission("app.example.authFull", &inherit, &request, &context),
                Authorization::Denied,
                "{aud}"
            );
            assert_eq!(
                authorize_permission(
                    "app.example.authFull",
                    &wildcard,
                    &request,
                    &IncludeContext::Unavailable
                ),
                Authorization::Denied,
                "{aud}"
            );
            let fixed = exact(
                json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":aud}),
            );
            assert_eq!(
                interpret_permission(&fixed, &IncludeContext::Unavailable).status,
                InterpretationStatus::Ignored,
                "{aud}"
            );
            assert_eq!(
                interpret_permission_in(
                    PermissionDomain::Granular,
                    &fixed,
                    &IncludeContext::Unavailable
                )
                .status,
                InterpretationStatus::Ignored,
                "{aud}"
            );
            let definition = exact(json!({"type":"permission-set","permissions":[
                {"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":aud}
            ]}));
            let set = admit_permission_set("app.example.authFull", &definition).unwrap();
            assert_eq!(
                authorize_permission_set(&set, &request, &context),
                Authorization::Denied,
                "{aud}"
            );
            let generated = adapter::permission_set_from_value(&exact(json!({
                "identity":"app.example.authFull","marker_type":"marker","permissions":[{
                    "status":"understood","reason":{"reason":"known-resource"},"unknown":{},"understood":null,
                    "declaration":exact_wire(&inherit)
                }]
            }))).unwrap();
            assert_eq!(
                authorize_generated_permission_set(&generated, &request, &context).unwrap(),
                Authorization::Denied,
                "{aud}"
            );
        }
    }

    #[test]
    fn permission_document_rejects_metadata_placement_and_grammar_violations() {
        fn document() -> serde_json::Value {
            json!({"lexicon":1,"id":"app.example.authFull","defs":{"main":{"type":"permission-set","permissions":[]}}})
        }
        for (pointer, value) in [
            ("/description", json!(4)),
            ("/revision", json!("1")),
            ("/defs/main/description", json!(false)),
            ("/defs/main/title", json!(7)),
            ("/defs/main/detail", json!([])),
            ("/defs/main/title:lang", json!([])),
            ("/defs/main/detail:lang", json!({"en":false})),
            ("/defs/main/title:lang", json!({"invalid_tag":"title"})),
        ] {
            let mut value_document = document();
            let (parent, field) = pointer.rsplit_once('/').unwrap();
            value_document
                .pointer_mut(parent)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert(field.into(), value);
            let failure = admit_permission_set_document(&exact(value_document)).unwrap_err();
            assert!(
                failure.pointer.starts_with(pointer),
                "{} vs {pointer}",
                failure.pointer
            );
        }
        for kind in [
            "query",
            "procedure",
            "subscription",
            "record",
            "permission-set",
        ] {
            let mut value = document();
            value["defs"]["named"] = json!({"type":kind});
            assert_eq!(
                admit_permission_set_document(&exact(value))
                    .unwrap_err()
                    .pointer,
                "/defs/named"
            );
        }
        for kind in [
            "permission",
            "params",
            "unknown",
            "ref",
            "union",
            "future-kind",
        ] {
            let mut value = document();
            value["defs"]["named"] = json!({"type":kind});
            assert_eq!(
                admit_permission_set_document(&exact(value))
                    .unwrap_err()
                    .pointer,
                "/defs/named/type"
            );
        }
        for name in ["", "bad#name", "bad@name", "bad name"] {
            let mut value = document();
            value["defs"]
                .as_object_mut()
                .unwrap()
                .insert(name.into(), json!({"type":"string"}));
            assert_eq!(
                admit_permission_set_document(&exact(value))
                    .unwrap_err()
                    .pointer,
                child_pointer("/defs", name)
            );
        }
        for (permission, pointer) in [
            (
                json!({"type":"permission","resource":"repo","collection":"app.example.post"}),
                "/collection",
            ),
            (
                json!({"type":"permission","resource":"repo","collection":[7]}),
                "/collection/0",
            ),
            (
                json!({"type":"permission","resource":"repo","collection":["app.example.post"],"description":7}),
                "/description",
            ),
            (
                json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":7}),
                "/aud",
            ),
            (
                json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"inheritAud":"true"}),
                "/inheritAud",
            ),
            (
                json!({"type":"permission","resource":"blob","accept":[false]}),
                "/accept/0",
            ),
        ] {
            let mut value = document();
            value["defs"]["main"]["permissions"] = json!([permission]);
            assert_eq!(
                admit_permission_set_document(&exact(value))
                    .unwrap_err()
                    .pointer,
                format!("/defs/main/permissions/0{pointer}")
            );
        }
        let mut valid = document();
        valid["description"] = json!("Description");
        valid["defs"]["main"]["title:lang"] =
            json!({"en-US":"Title","i-klingon":"Title","x-private":"Title"});
        valid["defs"]["main"]["detail:lang"] = json!({});
        valid["defs"]["main"]["permissions"] = json!([
            {"type":"permission","description":"explanation","resource":"rpc","lxm":["app.example.getPost","app.example.getPost"],"inheritAud":true,"aud":"*"},
            {"type":"permission","resource":"repo","collection":["app.example.post"],"future":1}
        ]);
        let set = admit_permission_set_document(&exact(valid)).unwrap();
        assert_eq!(
            interpret_permission(&set.permissions[0], &IncludeContext::Unavailable).status,
            InterpretationStatus::Ignored
        );
        assert_eq!(
            interpret_permission(&set.permissions[1], &IncludeContext::Unavailable).status,
            InterpretationStatus::Pending
        );
    }

    #[test]
    fn permission_document_accepts_fixed_audience_while_interpretation_ignores_it() {
        for audience in ["did:m:v#svc", "fixed-service", "", "did:METHOD:value#svc"] {
            let permission = json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":audience});
            let document = exact(json!({"lexicon":1,"id":"app.example.authFull",
                "defs":{"main":{"type":"permission-set","permissions":[permission.clone(),
                    {"type":"permission","resource":"repo","collection":["app.example.post"]}]}}}));
            let set = admit_permission_set_document(&document).unwrap();
            assert_eq!(set.permissions[0], exact(permission));
            let interpretation =
                interpret_permission(&set.permissions[0], &IncludeContext::Unavailable);
            assert_eq!(interpretation.status, InterpretationStatus::Ignored);
            assert!(matches!(
                interpretation.reason,
                PermissionReason::Invalid(_)
            ));
            assert_eq!(
                authorize_permission_set(
                    &set,
                    &rpc("app.example.getPost", audience),
                    &IncludeContext::Unavailable
                ),
                Authorization::Denied
            );
            assert_eq!(
                authorize_permission_set(
                    &set,
                    &repo("app.example.post", RepoAction::Create),
                    &IncludeContext::Unavailable
                ),
                Authorization::Allowed
            );
        }
    }

    #[test]
    fn permission_document_validates_auxiliary_definitions_with_supplier_profile() {
        fn document(helper: serde_json::Value) -> ExactJson {
            exact(json!({"lexicon":1,"id":"app.example.authFull","defs":{
                "main":{"type":"permission-set","permissions":[]}, "helper":helper
            }}))
        }
        for (helper, pointer, condition) in [
            (
                json!({"type":"object"}),
                "/defs/helper/properties",
                "MissingRequiredAttribute",
            ),
            (
                json!({"type":"array"}),
                "/defs/helper/items",
                "MissingAttribute",
            ),
            (
                json!({"type":"ref","ref":"#main"}),
                "/defs/helper/type",
                "TypeContext",
            ),
            (
                json!({"type":"integer","minimum":"0"}),
                "/defs/helper/minimum",
                "AttributeType",
            ),
            (
                json!({"type":"integer","minimum":2,"default":1}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
            (
                json!({"type":"string","format":"did","default":"wrong"}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
        ] {
            let failure = admit_permission_set_document(&document(helper)).unwrap_err();
            assert_eq!(
                (failure.pointer.as_str(), failure.condition),
                (pointer, condition)
            );
        }
        let valid = json!({"type":"object","required":["name"],"nullable":["name"],"properties":{
            "name":{"type":"string","format":"did","default":"did:m:v"},
            "values":{"type":"array","items":{"type":"integer","minimum":0,"maximum":2,"default":1}},
            "reference":{"type":"ref","ref":"#helper"},
            "union":{"type":"union","refs":["#helper"],"closed":true},
            "blob":{"type":"blob","accept":["image/*"],"maxSize":1024}
        }});
        assert!(admit_permission_set_document(&document(valid)).is_ok());
        assert!(admit_permission_set_document(&document(
            json!({"type":"string","format":"future-format","default":"unbound"})
        ))
        .is_ok());
        assert!(admit_permission_set_document(&document(
            json!({"type":"string","minGraphemes":1,"maxGraphemes":1,"default":"👩‍💻"})
        ))
        .is_ok());
        for (helper, pointer, condition) in [
            (
                json!({"type":"integer","minimum":2,"maximum":1}),
                "/defs/helper",
                "InvalidConstraintRange",
            ),
            (
                json!({"type":"boolean","const":true,"default":false}),
                "/defs/helper/default",
                "ExclusiveAttributes",
            ),
            (
                json!({"type":"boolean","default":1}),
                "/defs/helper/default",
                "AttributeType",
            ),
            (
                json!({"type":"string","minLength":-1}),
                "/defs/helper/minLength",
                "InvalidConstraintRange",
            ),
            (
                json!({"type":"string","minGraphemes":2,"default":"a"}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
            (
                json!({"type":"string","maxLength":1,"default":"é"}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
            (
                json!({"type":"integer","enum":[1,1]}),
                "/defs/helper/enum",
                "DuplicateName",
            ),
            (
                json!({"type":"integer","enum":[1,"x"]}),
                "/defs/helper/enum/1",
                "AttributeType",
            ),
            (
                json!({"type":"string","enum":["x"],"default":"y"}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
            (
                json!({"type":"string","format":4}),
                "/defs/helper/format",
                "AttributeType",
            ),
            (
                json!({"type":"string","knownValues":[false]}),
                "/defs/helper/knownValues/0",
                "AttributeType",
            ),
            (
                json!({"type":"bytes","minLength":3,"maxLength":2}),
                "/defs/helper",
                "InvalidConstraintRange",
            ),
            (
                json!({"type":"blob","accept":["invalid"]}),
                "/defs/helper/accept",
                "InvalidConstraintRange",
            ),
            (
                json!({"type":"blob","maxSize":"large"}),
                "/defs/helper/maxSize",
                "AttributeType",
            ),
            (
                json!({"type":"object","properties":{},"required":["missing"]}),
                "/defs/helper/required",
                "PresenceName",
            ),
            (
                json!({"type":"object","properties":{},"nullable":["missing"]}),
                "/defs/helper/nullable",
                "PresenceName",
            ),
            (
                json!({"type":"object","properties":{"nested":{"type":"object","properties":{}}}}),
                "/defs/helper/properties/nested/type",
                "TypeContext",
            ),
            (
                json!({"type":"array","items":{"type":"object","properties":{}}}),
                "/defs/helper/items/type",
                "TypeContext",
            ),
            (
                json!({"type":"array","items":{"type":"union","refs":[],"closed":true}}),
                "/defs/helper/items/refs",
                "EmptyClosedUnion",
            ),
            (
                json!({"type":"array","items":{"type":"ref"}}),
                "/defs/helper/items/ref",
                "MissingAttribute",
            ),
            (
                json!({"type":"array","items":{"type":"union","refs":["#helper","#helper"]}}),
                "/defs/helper/items/refs",
                "DuplicateName",
            ),
            (
                json!({"type":"string","default":4}),
                "/defs/helper/default",
                "AttributeType",
            ),
            (
                json!({"type":"string","enum":["x","x"]}),
                "/defs/helper/enum",
                "DuplicateName",
            ),
            (
                json!({"type":"string","minGraphemes":2,"default":"👩‍💻"}),
                "/defs/helper/default",
                "InvalidDefault",
            ),
            (
                json!({"type":"array","items":{"type":"union","refs":["#helper"],"closed":"yes"}}),
                "/defs/helper/items/closed",
                "AttributeType",
            ),
            (
                json!({"type":"object","properties":{"s":{"type":"string"}},"required":["s","s"]}),
                "/defs/helper/required",
                "DuplicateName",
            ),
            (
                json!({"type":"object","properties":true}),
                "/defs/helper/properties",
                "AttributeType",
            ),
        ] {
            let failure = admit_permission_set_document(&document(helper.clone()))
                .expect_err(&helper.to_string());
            assert_eq!(
                (failure.pointer.as_str(), failure.condition),
                (pointer, condition)
            );
        }
    }

    #[test]
    fn permission_rpc_deduplicates_methods_and_preserves_exact_declaration() {
        let permission = exact(json!({"type":"permission", "resource":"rpc",
            "lxm":["app.example.getPost","app.example.getPost"], "aud":"*"}));
        let context = IncludeContext::Unavailable;
        let interpretation = interpret_permission(&permission, &context);
        assert_eq!(interpretation.status, InterpretationStatus::Understood);
        assert_eq!(interpretation.declaration, permission);
        assert_eq!(
            member(&interpretation.declaration, "lxm").unwrap(),
            &exact(json!(["app.example.getPost", "app.example.getPost"]))
        );
        assert_eq!(
            interpretation.understood,
            Some(UnderstoodPermission::Rpc {
                methods: vec!["app.example.getPost".into()],
                audience: Audience::Any,
            })
        );
        let definition = exact(json!({"type":"permission-set", "permissions":[
            {"type":"permission", "resource":"rpc", "lxm":["app.example.getPost","app.example.getPost"], "aud":"*"}
        ]}));
        let set = admit_permission_set("app.example.authFull", &definition).unwrap();
        assert_eq!(set.permissions[0], permission);
        assert_eq!(
            authorize_permission_set(
                &set,
                &rpc("app.example.getPost", "did:web:api.example.com#svc"),
                &context
            ),
            Authorization::Allowed
        );
        for (permission, field) in [
            (
                json!({"type":"permission", "resource":"repo", "collection":["app.example.post","app.example.post"]}),
                "collection",
            ),
            (
                json!({"type":"permission", "resource":"repo", "collection":["app.example.post"], "action":["create","create"]}),
                "action",
            ),
        ] {
            let value = exact(permission.clone());
            let interpretation = interpret_permission(&value, &context);
            assert_eq!(interpretation.status, InterpretationStatus::Ignored);
            assert_eq!(interpretation.declaration, value);
            assert_eq!(
                authorize_permission(
                    "app.example.authFull",
                    &value,
                    &repo("app.example.post", RepoAction::Create),
                    &context
                ),
                Authorization::Denied
            );
            let definition = exact(json!({"type":"permission-set", "permissions":[permission]}));
            let failure = admit_permission_set("app.example.authFull", &definition).unwrap_err();
            assert_eq!(failure.pointer, format!("/defs/main/permissions/0/{field}"));
            assert_eq!(failure.condition, "invalid_permission");
        }
    }

    #[test]
    fn permission_namespace_authority_uses_segments() {
        for (collection, expected) in [
            ("app.example.post", Authorization::Allowed),
            ("app.example.child.post", Authorization::Allowed),
            ("app.parent", Authorization::Denied),
            ("app.other.post", Authorization::Denied),
            ("app.examples.post", Authorization::Denied),
            ("app.example", Authorization::Denied),
        ] {
            let permission =
                exact(json!({"type":"permission", "resource":"repo", "collection":[collection]}));
            assert_eq!(
                authorize_permission(
                    "app.example.authFull",
                    &permission,
                    &repo(collection, RepoAction::Create),
                    &IncludeContext::Unavailable
                ),
                expected
            );
        }
        let permission = exact(
            json!({"type":"permission", "resource":"repo", "collection":["app.example.deep.post"]}),
        );
        assert_eq!(
            authorize_permission(
                "app.example.deep.authFull",
                &permission,
                &repo("app.example.deep.post", RepoAction::Create),
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
        let permission = exact(
            json!({"type":"permission", "resource":"repo", "collection":["app.example.post"]}),
        );
        assert_eq!(
            authorize_permission(
                "app.example.deep.authFull",
                &permission,
                &repo("app.example.post", RepoAction::Create),
                &IncludeContext::Unavailable
            ),
            Authorization::Denied
        );
    }

    #[test]
    fn permission_repo_actions_default_and_attenuate() {
        let all = exact(
            json!({"type":"permission", "resource":"repo", "collection":["app.example.post"]}),
        );
        for action in [RepoAction::Create, RepoAction::Update, RepoAction::Delete] {
            assert_eq!(
                authorize_permission(
                    "app.example.authFull",
                    &all,
                    &repo("app.example.post", action),
                    &IncludeContext::Unavailable
                ),
                Authorization::Allowed
            );
        }
        let delete = exact(
            json!({"type":"permission", "resource":"repo", "collection":["app.example.post"], "action":["delete"]}),
        );
        assert_eq!(
            authorize_permission(
                "app.example.authFull",
                &delete,
                &repo("app.example.post", RepoAction::Create),
                &IncludeContext::Unavailable
            ),
            Authorization::Denied
        );
        assert_eq!(
            authorize_permission(
                "app.example.authFull",
                &delete,
                &repo("app.example.post", RepoAction::Delete),
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
        for collection in ["*", "app.example.*"] {
            assert_eq!(
                interpret_permission(
                    &exact(
                        json!({"type":"permission", "resource":"repo", "collection":[collection]})
                    ),
                    &IncludeContext::Unavailable
                )
                .status,
                InterpretationStatus::Ignored
            );
        }
        for actions in [
            json!(["create", "create"]),
            json!(["read"]),
            json!("delete"),
        ] {
            assert_eq!(interpret_permission(&exact(json!({"type":"permission", "resource":"repo", "collection":["app.example.post"], "action":actions})), &IncludeContext::Unavailable).status, InterpretationStatus::Ignored);
        }
    }

    #[test]
    fn permission_rpc_resolves_audience_context() {
        let inherit = exact(
            json!({"type":"permission", "resource":"rpc", "lxm":["app.example.getPost"], "inheritAud":true}),
        );
        let request = rpc("app.example.getPost", "did:web:api.example.com#svc");
        for (context, expected) in [
            (IncludeContext::Unavailable, Authorization::Unresolved),
            (
                IncludeContext::Resolved { audience: None },
                Authorization::Denied,
            ),
            (
                IncludeContext::Resolved {
                    audience: Some("did:web:api.example.com#svc".into()),
                },
                Authorization::Allowed,
            ),
            (
                IncludeContext::Resolved {
                    audience: Some("did:web:other.example.com#svc".into()),
                },
                Authorization::Denied,
            ),
            (
                IncludeContext::Resolved {
                    audience: Some("*".into()),
                },
                Authorization::Allowed,
            ),
        ] {
            assert_eq!(
                authorize_permission("app.example.authFull", &inherit, &request, &context),
                expected
            );
        }
        assert_eq!(
            interpret_permission(&inherit, &IncludeContext::Resolved { audience: None }).status,
            InterpretationStatus::Ignored
        );
        let wildcard = exact(
            json!({"type":"permission", "resource":"rpc", "lxm":["app.example.getPost"], "aud":"*"}),
        );
        assert_eq!(
            authorize_permission(
                "app.example.authFull",
                &wildcard,
                &request,
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
        for permission in [
            json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"inheritAud":true,"aud":"*"}),
            json!({"type":"permission","resource":"rpc","lxm":["*"],"aud":"*"}),
            json!({"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"aud":"did:web:api.example.com#svc"}),
        ] {
            assert_eq!(
                interpret_permission(&exact(permission), &IncludeContext::Unavailable).status,
                InterpretationStatus::Ignored
            );
        }
        let granular = exact(
            json!({"type":"permission","resource":"rpc","lxm":["*"],"aud":"did:web:api.example.com#svc"}),
        );
        assert_eq!(
            interpret_permission_in(
                PermissionDomain::Granular,
                &granular,
                &IncludeContext::Unavailable
            )
            .status,
            InterpretationStatus::Understood
        );
        for (lxm, expected) in [
            ("app.example.deep.getPost", Authorization::Allowed),
            ("app.example.deep.child.getPost", Authorization::Allowed),
            ("app.example.getPost", Authorization::Denied),
            ("app.example.sibling.getPost", Authorization::Denied),
            ("app.example.deeper.getPost", Authorization::Denied),
        ] {
            let permission =
                exact(json!({"type":"permission","resource":"rpc","lxm":[lxm],"aud":"*"}));
            assert_eq!(
                authorize_permission(
                    "app.example.deep.authFull",
                    &permission,
                    &rpc(lxm, "did:web:api.example.com#svc"),
                    &IncludeContext::Unavailable
                ),
                expected
            );
        }
    }

    #[test]
    fn permission_preserves_exact_unknown_and_skips_uninterpreted_entries() {
        let pending = rt::decode_json(r#"{"type":"permission","resource":"repo","collection":["app.example.post"],"future":{"integer":9007199254740993,"decimal":1.25}}"#).unwrap();
        let interpretation = interpret_permission(&pending, &IncludeContext::Unavailable);
        assert_eq!(interpretation.status, InterpretationStatus::Pending);
        assert_eq!(
            interpretation.unknown["future"],
            member(&pending, "future").unwrap().clone()
        );
        let ignored = exact(json!({"type":"permission", "resource":"blob", "accept":["*/*"]}));
        let interpretation = interpret_permission(&ignored, &IncludeContext::Unavailable);
        assert_eq!(interpretation.status, InterpretationStatus::Ignored);
        assert_eq!(
            interpretation.reason,
            PermissionReason::UnsupportedResource("blob".into())
        );
        assert_eq!(
            interpret_permission_in(
                PermissionDomain::DeclaredData,
                &ignored,
                &IncludeContext::Unavailable
            )
            .status,
            InterpretationStatus::DeclaredData
        );
        let set = PermissionSet {
            identity: "app.example.authFull".into(),
            permissions: vec![
                pending,
                ignored,
                exact(
                    json!({"type":"permission", "resource":"repo", "collection":["app.example.post"]}),
                ),
            ],
        };
        assert_eq!(
            authorize_permission_set(
                &set,
                &repo("app.example.post", RepoAction::Update),
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
        let set = PermissionSet {
            identity: "app.example.authFull".into(),
            permissions: vec![
                exact(
                    json!({"type":"permission", "resource":"rpc", "lxm":["app.example.getPost"], "inheritAud":true}),
                ),
                exact(
                    json!({"type":"permission", "resource":"rpc", "lxm":["app.example.getPost"], "aud":"*"}),
                ),
            ],
        };
        assert_eq!(
            authorize_permission_set(
                &set,
                &rpc("app.example.getPost", "did:web:api.example.com#svc"),
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
    }

    #[test]
    fn permission_admission_and_generated_values_are_independent_of_authorization() {
        let document = exact(
            json!({"lexicon":1,"id":"app.example.authFull","defs":{"main":{"type":"permission-set","permissions":[{"type":"permission","resource":"rpc","lxm":["app.example.getPost"],"inheritAud":true,"aud":"*"}]}}}),
        );
        let set = admit_permission_set_document(&document).unwrap();
        assert_eq!(
            interpret_permission(&set.permissions[0], &IncludeContext::Unavailable).status,
            InterpretationStatus::Ignored
        );
        let missing = exact(json!({"type":"permission-set"}));
        assert_eq!(
            admit_permission_set("app.example.authFull", &missing)
                .unwrap_err()
                .pointer,
            "/defs/main/permissions"
        );
        let generated = adapter::permission_set_from_value(&exact(json!({"identity":"app.example.authFull", "marker_type":"app.example.authFull@/defs/main", "permissions":[{"status":"understood", "reason":{"reason":"known-resource"}, "declaration":exact_wire(&exact(json!({"type":"permission","resource":"repo","collection":["app.example.post"]}))), "unknown":{}, "understood":{"resource":"repo","collections":["app.example.post"],"actions":["create","update","delete"]}}]}))).unwrap();
        assert_eq!(
            authorize_permission_set(
                &generated_permission_set(&generated).unwrap(),
                &repo("app.example.post", RepoAction::Create),
                &IncludeContext::Unavailable
            ),
            Authorization::Allowed
        );
        let library = crate::initialize_adapter().unwrap();
        for generated in &library.permission_sets {
            generated_permission_set(generated).unwrap();
        }
    }
}
