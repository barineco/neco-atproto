use crate::{external::exact_json, identity::valid_nsid, ExactJson};
use necoherence::type_signatures::ValueSemanticProfile;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub enum IncludeContext {
    Unavailable,
    Resolved { audience: Option<String> },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Authorization {
    Allowed,
    Denied,
    Unresolved,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resource", rename_all = "kebab-case", deny_unknown_fields)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RepoAction {
    Create,
    Update,
    Delete,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PermissionDomain {
    PermissionSet,
    Granular,
    DeclaredData,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum Audience {
    Any,
    Service(String),
    Inherit,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "resource", rename_all = "kebab-case", deny_unknown_fields)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "reason",
    content = "detail",
    rename_all = "kebab-case",
    deny_unknown_fields
)]
pub enum PermissionReason {
    KnownResource,
    UnknownFields(Vec<String>),
    UnsupportedResource(String),
    Invalid(String),
    OutsideGrammar,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InterpretationStatus {
    Understood,
    Pending,
    Ignored,
    DeclaredData,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionInterpretation {
    pub status: InterpretationStatus,
    pub reason: PermissionReason,
    #[serde(with = "exact_json")]
    pub declaration: ExactJson,
    #[serde(with = "exact_fields")]
    pub unknown: BTreeMap<String, ExactJson>,
    pub understood: Option<UnderstoodPermission>,
}

pub fn interpret_permission(
    permission: &ExactJson,
    context: &IncludeContext,
    profile: &ValueSemanticProfile,
) -> PermissionInterpretation {
    interpret_permission_in(
        PermissionDomain::PermissionSet,
        permission,
        context,
        profile,
    )
}

pub fn interpret_permission_in(
    domain: PermissionDomain,
    permission: &ExactJson,
    context: &IncludeContext,
    profile: &ValueSemanticProfile,
) -> PermissionInterpretation {
    let mut result = PermissionInterpretation {
        status: InterpretationStatus::Ignored,
        reason: PermissionReason::Invalid(
            "permission must be an object with type=permission".into(),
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
    if permission.get("type").and_then(ExactJson::text) != Some("permission") {
        return result;
    }
    let resource = permission
        .get("resource")
        .and_then(ExactJson::text)
        .unwrap_or("");
    let common_fields = ["type", "resource", "description"];
    let known: &[&str] = match resource {
        "repo" => &["collection", "action"],
        "rpc" => &["lxm", "aud", "inheritAud"],
        other => {
            result.reason = PermissionReason::UnsupportedResource(other.into());
            if let Some(fields) = permission.object() {
                result.unknown.extend(
                    fields
                        .iter()
                        .filter(|(key, _)| !common_fields.contains(&key.as_str()))
                        .cloned(),
                );
            }
            return result;
        }
    };
    if let Some(fields) = permission.object() {
        result.unknown.extend(
            fields
                .iter()
                .filter(|(k, _)| {
                    !common_fields.contains(&k.as_str()) && !known.contains(&k.as_str())
                })
                .cloned(),
        );
    }
    if permission
        .get("description")
        .is_some_and(|description| description.text().is_none())
    {
        result.reason = PermissionReason::Invalid("/description must be a string".into());
        return result;
    }
    if !result.unknown.is_empty() {
        result.status = InterpretationStatus::Pending;
        result.reason = PermissionReason::UnknownFields(result.unknown.keys().cloned().collect());
        return result;
    }
    let interpreted = (|| -> std::result::Result<UnderstoodPermission, String> {
        if resource == "repo" {
            let collections = repo_collections(permission, domain)?;
            let actions = match permission.get("action") {
                None => vec![RepoAction::Create, RepoAction::Update, RepoAction::Delete],
                Some(_) => unique_strings(permission, "action")?
                    .into_iter()
                    .map(|s| match s.as_str() {
                        "create" => Ok(RepoAction::Create),
                        "update" => Ok(RepoAction::Update),
                        "delete" => Ok(RepoAction::Delete),
                        _ => Err(format!("unknown repo action {s}")),
                    })
                    .collect::<std::result::Result<Vec<_>, _>>()?,
            };
            return Ok(UnderstoodPermission::Repo {
                collections,
                actions,
            });
        }
        let methods = rpc_methods(permission, domain)?;
        let inherit = match permission.get("inheritAud") {
            None => false,
            Some(ExactJson::Bool(v)) => *v,
            Some(_) => return Err("inheritAud must be boolean".into()),
        };
        if domain == PermissionDomain::Granular && permission.get("inheritAud").is_some() {
            return Err("inheritAud belongs to permission sets".into());
        }
        let audience = if inherit {
            if permission.get("aud").is_some() {
                return Err("aud and inheritAud=true coexist".into());
            }
            match context {
                IncludeContext::Resolved { audience: None } => {
                    return Err("include has no audience to inherit".into())
                }
                IncludeContext::Resolved {
                    audience: Some(aud),
                } if !service_audience(aud, profile) && aud != "*" => {
                    return Err("include audience must be a DID service reference".into())
                }
                _ => Audience::Inherit,
            }
        } else {
            match permission.get("aud").and_then(ExactJson::text) {
                Some("*") => Audience::Any,
                Some(aud) if domain == PermissionDomain::Granular && service_audience(aud, profile) => Audience::Service(aud.into()),
                _ => return Err("rpc audience must be wildcard in a set or DID service reference in a granular permission".into()),
            }
        };
        if methods.iter().any(|s| s == "*") && audience == Audience::Any {
            return Err("lxm and aud cannot both be wildcard".into());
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

fn string_array(permission: &ExactJson, field: &str) -> std::result::Result<Vec<String>, String> {
    let values = permission
        .get(field)
        .and_then(ExactJson::array)
        .ok_or_else(|| format!("{field} must be an array"))?;
    values
        .iter()
        .map(|value| {
            value
                .text()
                .map(str::to_owned)
                .ok_or_else(|| format!("{field} contains a non-string"))
        })
        .collect()
}
fn unique_strings(permission: &ExactJson, field: &str) -> std::result::Result<Vec<String>, String> {
    let mut values = string_array(permission, field)?;
    let mut unique = BTreeSet::new();
    if values.iter().any(|value| !unique.insert(value)) {
        return Err(format!("{field} contains a duplicate"));
    }
    values.sort();
    Ok(values)
}
fn repo_collections(
    permission: &ExactJson,
    domain: PermissionDomain,
) -> std::result::Result<Vec<String>, String> {
    valid_names(
        unique_strings(permission, "collection")?,
        "collection",
        domain,
    )
}
fn rpc_methods(
    permission: &ExactJson,
    domain: PermissionDomain,
) -> std::result::Result<Vec<String>, String> {
    let mut methods = valid_names(string_array(permission, "lxm")?, "lxm", domain)?;
    methods.sort();
    methods.dedup();
    Ok(methods)
}
fn valid_names(
    values: Vec<String>,
    field: &str,
    domain: PermissionDomain,
) -> std::result::Result<Vec<String>, String> {
    if values.is_empty() {
        return Err(format!("{field} must be nonempty"));
    }
    if values
        .iter()
        .any(|s| !valid_nsid(s) && !(domain == PermissionDomain::Granular && s == "*"))
    {
        return Err(format!(
            "{field} requires NSIDs; a full wildcard is limited to granular permissions"
        ));
    }
    Ok(values)
}
fn service_audience(value: &str, profile: &ValueSemanticProfile) -> bool {
    let Some((did, fragment)) = value.split_once('#') else {
        return false;
    };
    if fragment.is_empty() {
        return false;
    }
    if !profile
        .format_bindings
        .iter()
        .find(|binding| binding.name == "did")
        .is_some_and(|binding| {
            necoherence::semantic_validation::recognize_format(
                &binding.rule,
                profile.grapheme_rules.as_ref(),
                did,
            )
        })
    {
        return false;
    }
    let Some(identifier) = did
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
        .map(|(_, identifier)| identifier)
    else {
        return false;
    };
    percent_encoded_component(identifier, |byte| {
        byte.is_ascii_alphanumeric() || b"._:-".contains(&byte)
    }) && percent_encoded_component(fragment, |byte| {
        byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&byte)
    })
}
fn percent_encoded_component(value: &str, ordinary: impl Fn(u8) -> bool) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !ordinary(byte) {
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
    profile: &ValueSemanticProfile,
) -> Authorization {
    let interpretation = interpret_permission(permission, context, profile);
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
                || !service_audience(aud, profile)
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
    set_nsid: &str,
    permissions: &[ExactJson],
    request: &PermissionRequest,
    context: &IncludeContext,
    profile: &ValueSemanticProfile,
) -> Authorization {
    let mut unresolved = false;
    for permission in permissions {
        match authorize_permission(set_nsid, permission, request, context, profile) {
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

mod exact_fields {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        values: &BTreeMap<String, ExactJson>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        values
            .iter()
            .map(|(key, value)| (key, exact_json::ExactValue::from(value)))
            .collect::<BTreeMap<_, _>>()
            .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<String, ExactJson>, D::Error> {
        let values = BTreeMap::<String, exact_json::ExactValue>::deserialize(deserializer)?;
        values
            .into_iter()
            .map(|(key, value)| {
                value
                    .into_exact()
                    .map(|value| (key, value))
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}
