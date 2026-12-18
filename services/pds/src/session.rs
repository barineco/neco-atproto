//! Session-related operations for `PdsCore`.

use crate::account;
use crate::core::PdsCore;
use neco_atproto_server_core::context::PdsContextError;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;

/// `input` から DID 文字列を抽出する。
/// `String(s)` または `Object.did` フィールドを受け付ける。
fn extract_did_from_input(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or(PdsContextError::Unauthorized)
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::Unauthorized),
    }
}

/// `input` から DID 文字列を抽出する。
/// `String(s)`、`Object.did`、
/// `Object.access-jwt`、`Object.refresh-jwt` を受け付ける。
fn extract_did_via_full_token(
    input: &JsonValue,
    core: &PdsCore,
) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => {
            if let Some(did) = input.get("did").and_then(|v| v.as_str()) {
                Ok(did.to_owned())
            } else if let Some(token) = input.get("access-jwt").and_then(|v| v.as_str()) {
                core.did_for_session_token(token, Some("full"))
            } else if let Some(token) = input.get("refresh-jwt").and_then(|v| v.as_str()) {
                core.did_for_session_token(token, Some("refresh"))
            } else {
                Err(PdsContextError::Unauthorized)
            }
        }
        _ => Err(PdsContextError::Unauthorized),
    }
}

/// `input` から DID 文字列を抽出する。
/// `String(s)`、`Object.did`、
/// `Object.refresh-jwt` を受け付ける。
fn extract_did_via_refresh_token(
    input: &JsonValue,
    core: &mut PdsCore,
) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => {
            if let Some(did) = input.get("did").and_then(|v| v.as_str()) {
                Ok(did.to_owned())
            } else if let Some(token) = input.get("refresh-jwt").and_then(|v| v.as_str()) {
                core.did_for_session_token(token, Some("refresh"))
            } else {
                Err(PdsContextError::Unauthorized)
            }
        }
        _ => Err(PdsContextError::Unauthorized),
    }
}

pub(crate) fn get_session_info(
    core: &PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did = extract_did_via_full_token(&input, core)?;
    core.get_session_json(&did)
}

pub(crate) fn issue_session_pair(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did = if input.get("identifier").is_some() || input.get("password").is_some() {
        account::validate_credentials(core, &input)?
            .get("did")
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "issue_session_pair",
                    "did required",
                ))
            })?
            .to_owned()
    } else {
        extract_did_from_input(&input)?
    };
    let (access_jwt, refresh_jwt) = core.issue_session_pair_for_did_str(&did)?;
    Ok(JsonValue::Obj(vec![
        ("accessJwt".into(), JsonValue::Str(access_jwt)),
        ("refreshJwt".into(), JsonValue::Str(refresh_jwt)),
        ("did".into(), JsonValue::Str(did)),
    ]))
}

pub(crate) fn issue_session_pair_for_did(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did = extract_did_via_refresh_token(input, core)?;
    let (access_jwt, refresh_jwt) = core.issue_session_pair_for_did_str(&did)?;
    Ok(JsonValue::Obj(vec![
        ("accessJwt".into(), JsonValue::Str(access_jwt)),
        ("refreshJwt".into(), JsonValue::Str(refresh_jwt)),
    ]))
}

pub(crate) fn delete_sessions_for_did(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did = extract_did_via_full_token(input, core)?;
    core.delete_sessions_for_did_str(&did)?;
    Ok(JsonValue::Obj(vec![]))
}

pub(crate) fn get_session_account_json(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did = extract_did_from_input(input)?;
    core.get_session_json(&did)
}

pub(crate) fn describe_server(
    core: &PdsCore,
    _input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let mut fields = vec![
        (
            "did".into(),
            JsonValue::Str(core.server_did.as_str().to_owned()),
        ),
        (
            "availableUserDomains".into(),
            JsonValue::Arr(
                core.available_user_domains
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        ),
        (
            "inviteCodeRequired".into(),
            JsonValue::Bool(core.admin_config.invite_code_required),
        ),
    ];
    if let Some(email) = &core.contact_email {
        fields.push((
            "contact".into(),
            JsonValue::Obj(vec![("email".into(), JsonValue::Str(email.clone()))]),
        ));
    }
    Ok(JsonValue::Obj(fields))
}
