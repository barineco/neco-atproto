use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};
use neco_atproto_server_core::http_host::{
    http::{HeaderMap, StatusCode},
    IntoResponse, Request, Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::account::{
    account_lifecycle_administration, transition_persistent_account, AccountAvailability,
    AccountLifecycleAdministrationPort, AccountTransitionAction, KnownAccountStatus,
    PreservedAccountStatus,
};
use crate::builder::SharedState;
use crate::http::{query_param, rfc3339_now};
use crate::persistent_state::PersistentStateStore;
use crate::storage_ports::{
    BlobMeta, MetadataBatchOp, PdsMetadataStore, TABLE_BLOB_META, TABLE_INVITE_CODES,
};

pub const PATH_HEALTH: &str = "/xrpc/_health";
pub const PATH_GET_ACCOUNT_INFO: &str = "/xrpc/com.atproto.admin.getAccountInfo";
pub const PATH_LIST_ACCOUNTS: &str = "/xrpc/neco.pds.admin.listAccounts";
pub const PATH_UPDATE_SUBJECT_STATUS: &str = "/xrpc/com.atproto.admin.updateSubjectStatus";
pub const PATH_UPDATE_ACCOUNT_STATUS: &str = "/xrpc/neco.pds.admin.updateAccountStatus";
pub const PATH_CREATE_INVITE_CODE: &str = "/xrpc/com.atproto.server.createInviteCode";
pub const PATH_LIST_INVITE_CODES: &str = "/xrpc/neco.pds.admin.listInviteCodes";
pub const PATH_DISABLE_INVITE_CODES: &str = "/xrpc/com.atproto.admin.disableInviteCodes";
pub const PATH_LIST_REPOS: &str = "/xrpc/neco.pds.admin.listRepos";
pub const PATH_GET_SERVER_STATS: &str = "/xrpc/neco.pds.admin.getServerStats";

const ADMIN_USERNAME: &[u8] = b"admin";
const ADMIN_CAPABILITY_SEED: &[u8] = b"neco-atproto-pds-admin-basic-auth";
const DEFAULT_PAGE_LIMIT: usize = 50;
const MAX_PAGE_LIMIT: usize = 100;

pub(crate) fn is_admin_or_health_path(path: &str) -> bool {
    matches!(
        path,
        PATH_HEALTH
            | PATH_GET_ACCOUNT_INFO
            | PATH_LIST_ACCOUNTS
            | PATH_UPDATE_SUBJECT_STATUS
            | PATH_UPDATE_ACCOUNT_STATUS
            | PATH_CREATE_INVITE_CODE
            | PATH_LIST_INVITE_CODES
            | PATH_DISABLE_INVITE_CODES
            | PATH_LIST_REPOS
            | PATH_GET_SERVER_STATS
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminConfig {
    pub password: Option<String>,
    pub invite_code_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCodeUse {
    pub used_by: String,
    pub used_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteCodeRecord {
    pub code: String,
    pub available: u32,
    pub disabled: bool,
    pub for_account: Option<String>,
    pub uses: Vec<InviteCodeUse>,
    pub created_at: String,
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    (status, [("content-type", "application/json")], bytes).into_response()
}

fn error_response(status: StatusCode, error: &str, message: impl Into<String>) -> Response {
    json_response(
        status,
        &json!({
            "error": error,
            "message": message.into(),
        }),
    )
}

fn auth_required_response() -> Response {
    error_response(
        StatusCode::UNAUTHORIZED,
        "AuthenticationRequired",
        "admin authentication required",
    )
}

fn header_case_insensitive<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

pub fn require_admin_auth(headers: &HeaderMap, config: &AdminConfig) -> Result<(), Response> {
    let Some(expected_password) = config.password.as_deref().filter(|p| !p.is_empty()) else {
        return Err(auth_required_response());
    };
    let Some(raw_header) = header_case_insensitive(headers, "authorization") else {
        return Err(auth_required_response());
    };
    if !raw_header
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        return Err(auth_required_response());
    }
    let encoded = &raw_header[6..];
    if encoded.is_empty() {
        return Err(auth_required_response());
    }
    let decoded = neco_base64::decode(encoded).map_err(|_| auth_required_response())?;
    let credentials = String::from_utf8(decoded).map_err(|_| auth_required_response())?;
    let Some((username, password)) = credentials.split_once(':') else {
        return Err(auth_required_response());
    };
    let user_ok = constant_time_eq(username.as_bytes(), ADMIN_USERNAME);
    let pass_ok = constant_time_eq(password.as_bytes(), expected_password.as_bytes());
    if user_ok && pass_ok {
        Ok(())
    } else {
        Err(auth_required_response())
    }
}

pub(crate) fn verify_invite_code_in_store(
    metadata: &dyn PdsMetadataStore,
    invite_code_required: bool,
    code: Option<&str>,
) -> Result<(), PdsContextError> {
    if !invite_code_required {
        return Ok(());
    }
    let code = code
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PdsContextError::InvalidInviteCode("invite code is required".to_owned()))?;
    let Some(bytes) = metadata.get_kv(TABLE_INVITE_CODES, code).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("invite code loading failed").with_source(error),
        )
    })?
    else {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code not found".to_owned(),
        ));
    };
    let record: InviteCodeRecord = serde_json::from_slice(&bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("invite code decoding failed").with_source(error),
        )
    })?;
    if record.disabled {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code is disabled".to_owned(),
        ));
    }
    if record.available == 0 {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code has no remaining uses".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn prepare_invite_code_consumption(
    metadata: &dyn PdsMetadataStore,
    invite_code_required: bool,
    code: Option<&str>,
    used_by: &str,
    used_at: &str,
) -> Result<Option<MetadataBatchOp>, PdsContextError> {
    if !invite_code_required {
        return Ok(None);
    }
    let code = code
        .filter(|value| !value.is_empty())
        .ok_or_else(|| PdsContextError::InvalidInviteCode("invite code is required".to_owned()))?;
    let Some(bytes) = metadata.get_kv(TABLE_INVITE_CODES, code).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("invite code loading failed").with_source(error),
        )
    })?
    else {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code not found".to_owned(),
        ));
    };
    let mut record: InviteCodeRecord = serde_json::from_slice(&bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("invite code decoding failed").with_source(error),
        )
    })?;
    if record.disabled {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code is disabled".to_owned(),
        ));
    }
    if record.available == 0 {
        return Err(PdsContextError::InvalidInviteCode(
            "invite code has no remaining uses".to_owned(),
        ));
    }
    record.available -= 1;
    record.uses.push(InviteCodeUse {
        used_by: used_by.to_owned(),
        used_at: used_at.to_owned(),
    });
    let encoded = serde_json::to_vec(&record).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("invite code encoding failed").with_source(error),
        )
    })?;
    Ok(Some(MetadataBatchOp::Put {
        table: TABLE_INVITE_CODES,
        key: record.code,
        value: encoded,
    }))
}

fn generate_invite_code() -> Result<String, Response> {
    let secret = neco_secp::SecretKey::generate().map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "invite code entropy generation failed",
        )
    })?;
    let hex = crate::core::hex_lower(&secret.to_bytes()[..12]);
    Ok(format!(
        "pds-{}-{}-{}",
        &hex[0..8],
        &hex[8..16],
        &hex[16..24]
    ))
}

static ADMIN_ACTION_SEQ: AtomicU64 = AtomicU64::new(1);

fn admin_capability_identity() -> Result<String, Response> {
    let seq = ADMIN_ACTION_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut seed = Vec::with_capacity(ADMIN_CAPABILITY_SEED.len() + 9);
    seed.extend_from_slice(ADMIN_CAPABILITY_SEED);
    seed.push(b':');
    seed.extend_from_slice(&seq.to_le_bytes());
    crate::content_hash::sha256_hex(&seed).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "admin capability identity digest failed",
        )
    })
}

fn parse_pagination(raw_query: Option<&str>) -> Result<(usize, Option<String>), Response> {
    let limit = match raw_query.and_then(|q| query_param(q, "limit")) {
        None => DEFAULT_PAGE_LIMIT,
        Some(raw) => {
            let parsed = raw.parse::<usize>().map_err(|_| {
                error_response(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "limit must be an integer between 1 and 100",
                )
            })?;
            if parsed == 0 || parsed > MAX_PAGE_LIMIT {
                return Err(error_response(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "limit must be between 1 and 100",
                ));
            }
            parsed
        }
    };
    let cursor = match raw_query.and_then(|q| query_param(q, "cursor")) {
        None => None,
        Some(raw) if raw.is_empty() => {
            return Err(error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "cursor must not be empty",
            ));
        }
        Some(raw) => Some(raw),
    };
    Ok((limit, cursor))
}

struct ParsedAccountMeta {
    did: String,
    handle: String,
    indexed_at: Option<String>,
    active: bool,
    status: String,
}

fn parse_account_meta(bytes: &[u8]) -> Result<ParsedAccountMeta, Response> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "account JSON decoding failed",
        )
    })?;
    let did = value
        .get("did")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account DID is absent",
            )
        })?
        .to_owned();
    let handle = value
        .get("handle")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account handle is absent",
            )
        })?
        .to_owned();
    let indexed_at = value
        .get("indexedAt")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let availability: AccountAvailability =
        serde_json::from_value(value.get("availability").cloned().ok_or_else(|| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account availability is absent",
            )
        })?)
        .map_err(|_| {
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account availability decoding failed",
            )
        })?;
    let active = availability.is_available();
    let status = match availability.status() {
        Some(status) => status.as_wire().to_owned(),
        None if active => "active".to_owned(),
        None => "inactive".to_owned(),
    };
    Ok(ParsedAccountMeta {
        did,
        handle,
        indexed_at,
        active,
        status,
    })
}

fn deduplicated_session_count(
    persistent: &PersistentStateStore,
    did: &str,
) -> Result<u64, Response> {
    let sessions = persistent.sessions_for_did(did).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "session inventory loading failed",
        )
    })?;
    let mut pairs = BTreeSet::new();
    for (hash, bytes) in sessions {
        let paired = serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| {
            v.get("pairedTokenHash")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
        let pair = match paired {
            Some(other) if other < hash => (other, hash),
            Some(other) => (hash, other),
            None => (hash.clone(), hash),
        };
        pairs.insert(pair);
    }
    Ok(pairs.len() as u64)
}

fn build_account_info_json(
    meta: &ParsedAccountMeta,
    rev: Option<&str>,
    session_count: u64,
) -> Value {
    json!({
        "did": meta.did,
        "handle": meta.handle,
        "indexedAt": meta.indexed_at,
        "status": meta.status,
        "active": meta.active,
        "rev": rev,
        "sessionCount": session_count,
    })
}

fn map_transition_error(err: PdsContextError) -> Response {
    match err {
        PdsContextError::NotFound => error_response(
            StatusCode::NOT_FOUND,
            "AccountNotFound",
            "account not found",
        ),
        PdsContextError::Forbidden => error_response(
            StatusCode::from_u16(403),
            "Forbidden",
            "account status transition is forbidden",
        ),
        PdsContextError::InvalidRequest(failure) => error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            failure.to_string(),
        ),
        PdsContextError::InvalidInviteCode(message) => {
            error_response(StatusCode::BAD_REQUEST, "InvalidInviteCode", message)
        }
        PdsContextError::Unauthorized => auth_required_response(),
        PdsContextError::Unavailable(failure) => error_response(
            StatusCode::from_u16(503),
            "ServiceUnavailable",
            failure.to_string(),
        ),
        PdsContextError::Internal(failure) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            failure.to_string(),
        ),
    }
}

pub(crate) fn handle_health() -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "version": env!("CARGO_PKG_VERSION"),
        }),
    )
}

pub(crate) fn handle_get_account_info(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let Some(did_raw) = req.raw_query().and_then(|q| query_param(q, "did")) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "did query parameter is required",
        );
    };
    let did = match Did::new(did_raw) {
        Ok(did) => did,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "did query parameter is invalid",
            )
        }
    };
    let account_bytes = match core.store.get_account_by_did(did.as_str()) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return error_response(
                StatusCode::NOT_FOUND,
                "AccountNotFound",
                "account not found",
            )
        }
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account loading failed",
            )
        }
    };
    let meta = match parse_account_meta(&account_bytes) {
        Ok(meta) => meta,
        Err(resp) => return resp,
    };
    let persistent = match core.repository_store.persistent() {
        Ok(persistent) => persistent,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository state lock failed",
            )
        }
    };
    let rev = match persistent.get_repo_head(did.as_str()) {
        Ok(head) => head.map(|h| h.revision),
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository head loading failed",
            )
        }
    };
    let session_count = match deduplicated_session_count(&persistent, did.as_str()) {
        Ok(count) => count,
        Err(resp) => return resp,
    };
    json_response(
        StatusCode::OK,
        &build_account_info_json(&meta, rev.as_deref(), session_count),
    )
}

pub(crate) fn handle_list_accounts(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let (limit, cursor) = match parse_pagination(req.raw_query()) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let persistent = match core.repository_store.persistent() {
        Ok(persistent) => persistent,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository state lock failed",
            )
        }
    };
    let mut accounts = match persistent.all_accounts() {
        Ok(items) => items,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "accounts loading failed",
            )
        }
    };
    accounts.sort_by(|left, right| left.0.cmp(&right.0));
    let repo_heads = match persistent.all_repo_heads() {
        Ok(heads) => heads,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository heads loading failed",
            )
        }
    };
    let mut filtered: Vec<(String, Vec<u8>)> = accounts
        .into_iter()
        .filter(|(did, _)| cursor.as_deref().is_none_or(|c| did.as_str() > c))
        .take(limit + 1)
        .collect();
    let has_more = filtered.len() > limit;
    if has_more {
        filtered.truncate(limit);
    }
    let next_cursor = has_more
        .then(|| filtered.last().map(|(did, _)| did.clone()))
        .flatten();
    let mut items = Vec::with_capacity(filtered.len());
    for (did, bytes) in &filtered {
        let meta = match parse_account_meta(bytes) {
            Ok(meta) => meta,
            Err(resp) => return resp,
        };
        let rev = repo_heads.get(did).map(|h| h.revision.as_str());
        let session_count = match deduplicated_session_count(&persistent, did) {
            Ok(count) => count,
            Err(resp) => return resp,
        };
        items.push(build_account_info_json(&meta, rev, session_count));
    }
    let mut body = json!({ "accounts": items });
    if let (Some(obj), Some(next)) = (body.as_object_mut(), next_cursor) {
        obj.insert("cursor".to_owned(), Value::String(next));
    }
    json_response(StatusCode::OK, &body)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StatusAttr {
    applied: bool,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateSubjectStatusInput {
    subject: SubjectRefInput,
    takedown: Option<StatusAttr>,
    deactivated: Option<StatusAttr>,
}

#[derive(Debug, Deserialize)]
struct SubjectRefInput {
    #[serde(rename = "$type")]
    kind: String,
    did: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CurrentSubjectState {
    Available,
    Takendown,
    Deactivated,
    Suspended,
    Deleted,
    OtherUnavailable,
}

impl CurrentSubjectState {
    fn from_availability(availability: &AccountAvailability) -> Self {
        match availability {
            AccountAvailability::Available { status: None, .. } => Self::Available,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Takendown)),
                ..
            } => Self::Takendown,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Deactivated)),
                ..
            } => Self::Deactivated,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Suspended)),
                ..
            } => Self::Suspended,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Deleted)),
                ..
            } => Self::Deleted,
            _ => Self::OtherUnavailable,
        }
    }
}

enum SubjectStatusRequest {
    Takedown(StatusAttr),
    Deactivated(StatusAttr),
}

enum SubjectStatusDecision {
    NoOp,
    Transition(AccountTransitionAction),
}

fn decide_subject_status_transition(
    current: CurrentSubjectState,
    request: &SubjectStatusRequest,
) -> SubjectStatusDecision {
    match (current, request) {
        (CurrentSubjectState::Takendown, SubjectStatusRequest::Takedown(attr)) if attr.applied => {
            SubjectStatusDecision::NoOp
        }
        (_, SubjectStatusRequest::Takedown(attr)) if attr.applied => {
            SubjectStatusDecision::Transition(AccountTransitionAction::Takedown)
        }
        (CurrentSubjectState::Takendown, SubjectStatusRequest::Takedown(_)) => {
            SubjectStatusDecision::Transition(AccountTransitionAction::Activate)
        }
        (_, SubjectStatusRequest::Takedown(_)) => SubjectStatusDecision::NoOp,
        (CurrentSubjectState::Deactivated, SubjectStatusRequest::Deactivated(attr))
            if attr.applied =>
        {
            SubjectStatusDecision::NoOp
        }
        (_, SubjectStatusRequest::Deactivated(attr)) if attr.applied => {
            SubjectStatusDecision::Transition(AccountTransitionAction::Deactivate {
                delete_after: None,
            })
        }
        (CurrentSubjectState::Deactivated, SubjectStatusRequest::Deactivated(_)) => {
            SubjectStatusDecision::Transition(AccountTransitionAction::Activate)
        }
        (_, SubjectStatusRequest::Deactivated(_)) => SubjectStatusDecision::NoOp,
    }
}

fn load_subject_state(
    core: &crate::core::PdsCore,
    did: &Did,
) -> Result<CurrentSubjectState, Response> {
    let account_bytes = match core.store.get_account_by_did(did.as_str()) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(error_response(
                StatusCode::NOT_FOUND,
                "AccountNotFound",
                "account not found",
            ))
        }
        Err(_) => {
            return Err(error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "account loading failed",
            ))
        }
    };
    let account = crate::core::PdsCore::decode_account_bytes(&account_bytes).map_err(|_| {
        error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "account decoding failed",
        )
    })?;
    Ok(CurrentSubjectState::from_availability(
        &account.availability,
    ))
}

pub(crate) fn handle_update_subject_status(req: Request, state: SharedState) -> Response {
    let mut core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let body = req.into_body();
    let input: UpdateSubjectStatusInput = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid updateSubjectStatus JSON body",
            )
        }
    };
    if input.subject.kind != "com.atproto.admin.defs#repoRef" {
        return error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "subject.$type must be com.atproto.admin.defs#repoRef",
        );
    }
    let did = match Did::new(&input.subject.did) {
        Ok(did) => did,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "subject.did is invalid",
            )
        }
    };
    let requested = match (input.takedown, input.deactivated) {
        (None, None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "either takedown or deactivated must be provided",
            );
        }
        (Some(_), Some(_)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "takedown and deactivated cannot both be provided simultaneously",
            );
        }
        (Some(attr), None) => SubjectStatusRequest::Takedown(attr),
        (None, Some(attr)) => SubjectStatusRequest::Deactivated(attr),
    };
    let current_state = match load_subject_state(&core, &did) {
        Ok(state) => state,
        Err(resp) => return resp,
    };
    let decision = decide_subject_status_transition(current_state, &requested);
    let actual_state = match decision {
        SubjectStatusDecision::NoOp => current_state,
        SubjectStatusDecision::Transition(action) => {
            let capability = match admin_capability_identity() {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            let observed_at = rfc3339_now();
            if let Err(err) =
                transition_persistent_account(&mut core, &did, action, &capability, &observed_at)
            {
                return map_transition_error(err);
            }
            match load_subject_state(&core, &did) {
                Ok(state) => state,
                Err(resp) => return resp,
            }
        }
    };
    let mut response = json!({
        "subject": {
            "$type": "com.atproto.admin.defs#repoRef",
            "did": did.as_str(),
        }
    });
    if let Some(obj) = response.as_object_mut() {
        let insert_attr =
            |obj: &mut serde_json::Map<String, Value>, key: &str, attr: StatusAttr| {
                if let Ok(val) = serde_json::to_value(attr) {
                    obj.insert(key.to_owned(), val);
                }
            };
        match actual_state {
            CurrentSubjectState::Takendown => {
                let takedown_ref = match &requested {
                    SubjectStatusRequest::Takedown(attr) if attr.applied => attr.reference.clone(),
                    _ => None,
                };
                insert_attr(
                    obj,
                    "takedown",
                    StatusAttr {
                        applied: true,
                        reference: takedown_ref,
                    },
                );
                if matches!(requested, SubjectStatusRequest::Deactivated(_)) {
                    insert_attr(
                        obj,
                        "deactivated",
                        StatusAttr {
                            applied: false,
                            reference: None,
                        },
                    );
                }
            }
            CurrentSubjectState::Deactivated => {
                let deactivated_ref = match &requested {
                    SubjectStatusRequest::Deactivated(attr) if attr.applied => {
                        attr.reference.clone()
                    }
                    _ => None,
                };
                insert_attr(
                    obj,
                    "deactivated",
                    StatusAttr {
                        applied: true,
                        reference: deactivated_ref,
                    },
                );
                if matches!(requested, SubjectStatusRequest::Takedown(_)) {
                    insert_attr(
                        obj,
                        "takedown",
                        StatusAttr {
                            applied: false,
                            reference: None,
                        },
                    );
                }
            }
            CurrentSubjectState::Available
            | CurrentSubjectState::Suspended
            | CurrentSubjectState::Deleted
            | CurrentSubjectState::OtherUnavailable => match requested {
                SubjectStatusRequest::Takedown(_) => {
                    insert_attr(
                        obj,
                        "takedown",
                        StatusAttr {
                            applied: false,
                            reference: None,
                        },
                    );
                }
                SubjectStatusRequest::Deactivated(_) => {
                    insert_attr(
                        obj,
                        "deactivated",
                        StatusAttr {
                            applied: false,
                            reference: None,
                        },
                    );
                }
            },
        }
    }
    json_response(StatusCode::OK, &response)
}

#[derive(Debug, Deserialize)]
struct UpdateAccountStatusInput {
    did: String,
    action: String,
}

pub(crate) fn handle_update_account_status(req: Request, state: SharedState) -> Response {
    let mut core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let body = req.into_body();
    let input: UpdateAccountStatusInput = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid updateAccountStatus JSON body",
            )
        }
    };
    let did = match Did::new(&input.did) {
        Ok(did) => did,
        Err(_) => {
            return error_response(StatusCode::BAD_REQUEST, "InvalidRequest", "did is invalid")
        }
    };
    let capability = match admin_capability_identity() {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let observed_at = rfc3339_now();
    let (status_wire, active, result) = match input.action.as_str() {
        "activate" => (
            "active",
            true,
            account_lifecycle_administration(&mut core)
                .activate(&did, &capability, &observed_at)
                .map(|_| ()),
        ),
        "suspend" => (
            "suspended",
            false,
            account_lifecycle_administration(&mut core).suspend(&did, &capability, &observed_at),
        ),
        "takedown" => (
            "takendown",
            false,
            account_lifecycle_administration(&mut core).takedown(&did, &capability, &observed_at),
        ),
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "action must be one of activate, suspend, takedown",
            )
        }
    };
    if let Err(err) = result {
        return map_transition_error(err);
    }
    json_response(
        StatusCode::OK,
        &json!({
            "did": did.as_str(),
            "status": status_wire,
            "active": active,
        }),
    )
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInviteCodeInput {
    use_count: u32,
    for_account: Option<String>,
}

pub(crate) fn handle_create_invite_code(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let body = req.into_body();
    let input: CreateInviteCodeInput = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid createInviteCode JSON body",
            )
        }
    };
    if input.use_count == 0 {
        return error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            "useCount must be greater than 0",
        );
    }
    let for_account = match input.for_account {
        None => None,
        Some(raw) => match Did::new(raw) {
            Ok(did) => Some(did.as_str().to_owned()),
            Err(_) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    "forAccount must be a valid DID",
                )
            }
        },
    };
    let metadata = match core.metadata_store() {
        Ok(store) => store,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "metadata store access failed",
            )
        }
    };
    let mut code = None;
    for _ in 0..8 {
        let candidate = match generate_invite_code() {
            Ok(value) => value,
            Err(resp) => return resp,
        };
        match metadata.get_kv(TABLE_INVITE_CODES, &candidate) {
            Ok(None) => {
                code = Some(candidate);
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "invite code lookup failed",
                )
            }
        }
    }
    let Some(code) = code else {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "invite code generation collided",
        );
    };
    let record = InviteCodeRecord {
        code: code.clone(),
        available: input.use_count,
        disabled: false,
        for_account,
        uses: Vec::new(),
        created_at: rfc3339_now(),
    };
    let encoded = match serde_json::to_vec(&record) {
        Ok(bytes) => bytes,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invite code encoding failed",
            )
        }
    };
    if metadata
        .put_kv(TABLE_INVITE_CODES, &code, &encoded)
        .is_err()
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "invite code persistence failed",
        );
    }
    json_response(StatusCode::OK, &json!({ "code": code }))
}

pub(crate) fn handle_list_invite_codes(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let metadata = match core.metadata_store() {
        Ok(store) => store,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "metadata store access failed",
            )
        }
    };
    let entries = match metadata.list_kv(TABLE_INVITE_CODES) {
        Ok(entries) => entries,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invite codes listing failed",
            )
        }
    };
    let mut records = Vec::with_capacity(entries.len());
    for (_, bytes) in entries {
        let record: InviteCodeRecord = match serde_json::from_slice(&bytes) {
            Ok(record) => record,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "invite code decoding failed",
                )
            }
        };
        records.push(record);
    }
    records.sort_by(|left, right| left.code.cmp(&right.code));
    json_response(StatusCode::OK, &json!({ "codes": records }))
}

#[derive(Debug, Deserialize)]
struct DisableInviteCodesInput {
    #[serde(default)]
    codes: Vec<String>,
    #[serde(default)]
    accounts: Vec<String>,
}

pub(crate) fn handle_disable_invite_codes(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let body = req.into_body();
    let input: DisableInviteCodesInput = match serde_json::from_slice(&body) {
        Ok(input) => input,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid disableInviteCodes JSON body",
            )
        }
    };
    let target_codes: BTreeSet<&str> = input.codes.iter().map(String::as_str).collect();
    let target_accounts: BTreeSet<&str> = input.accounts.iter().map(String::as_str).collect();
    let metadata = match core.metadata_store() {
        Ok(store) => store,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "metadata store access failed",
            )
        }
    };
    let entries = match metadata.list_kv(TABLE_INVITE_CODES) {
        Ok(entries) => entries,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invite codes listing failed",
            )
        }
    };
    let mut ops = Vec::new();
    let mut disabled_count = 0u64;
    for (_, bytes) in entries {
        let mut record: InviteCodeRecord = match serde_json::from_slice(&bytes) {
            Ok(record) => record,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "invite code decoding failed",
                )
            }
        };
        let matches_code = target_codes.contains(record.code.as_str());
        let matches_account = record
            .for_account
            .as_deref()
            .is_some_and(|did| target_accounts.contains(did));
        if (matches_code || matches_account) && !record.disabled {
            record.disabled = true;
            let encoded = match serde_json::to_vec(&record) {
                Ok(encoded) => encoded,
                Err(_) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "InternalServerError",
                        "invite code encoding failed",
                    )
                }
            };
            ops.push(MetadataBatchOp::Put {
                table: TABLE_INVITE_CODES,
                key: record.code,
                value: encoded,
            });
            disabled_count += 1;
        }
    }
    if !ops.is_empty() && metadata.apply_batch(&ops).is_err() {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalServerError",
            "invite code update failed",
        );
    }
    json_response(StatusCode::OK, &json!({ "disabledCount": disabled_count }))
}

pub(crate) fn handle_list_repos(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let (limit, cursor) = match parse_pagination(req.raw_query()) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };
    let persistent = match core.repository_store.persistent() {
        Ok(persistent) => persistent,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository state lock failed",
            )
        }
    };
    let mut accounts = match persistent.all_accounts() {
        Ok(items) => items,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "accounts loading failed",
            )
        }
    };
    accounts.sort_by(|left, right| left.0.cmp(&right.0));
    let repo_heads = match persistent.all_repo_heads() {
        Ok(heads) => heads,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository heads loading failed",
            )
        }
    };
    let mut filtered: Vec<(String, Vec<u8>)> = accounts
        .into_iter()
        .filter(|(did, _)| cursor.as_deref().is_none_or(|c| did.as_str() > c))
        .take(limit + 1)
        .collect();
    let has_more = filtered.len() > limit;
    if has_more {
        filtered.truncate(limit);
    }
    let next_cursor = has_more
        .then(|| filtered.last().map(|(did, _)| did.clone()))
        .flatten();
    let mut repos = Vec::with_capacity(filtered.len());
    for (did, bytes) in &filtered {
        let meta = match parse_account_meta(bytes) {
            Ok(meta) => meta,
            Err(resp) => return resp,
        };
        let head_entry = repo_heads.get(did);
        repos.push(json!({
            "did": meta.did,
            "handle": meta.handle,
            "head": head_entry.map(|h| h.commit_cid.as_str()),
            "rev": head_entry.map(|h| h.revision.as_str()),
            "active": meta.active,
            "status": meta.status,
        }));
    }
    let mut body = json!({ "repos": repos });
    if let (Some(obj), Some(next)) = (body.as_object_mut(), next_cursor) {
        obj.insert("cursor".to_owned(), Value::String(next));
    }
    json_response(StatusCode::OK, &body)
}

pub(crate) fn handle_get_server_stats(req: Request, state: SharedState) -> Response {
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            )
        }
    };
    if let Err(resp) = require_admin_auth(req.headers(), &core.admin_config) {
        return resp;
    }
    let persistent = match core.repository_store.persistent() {
        Ok(persistent) => persistent,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository state lock failed",
            )
        }
    };
    let accounts = match persistent.all_accounts() {
        Ok(items) => items,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "accounts loading failed",
            )
        }
    };
    let mut active_count = 0u64;
    let mut suspended_count = 0u64;
    let mut takendown_count = 0u64;
    let mut deactivated_count = 0u64;
    for (_, bytes) in &accounts {
        let meta = match parse_account_meta(bytes) {
            Ok(meta) => meta,
            Err(resp) => return resp,
        };
        if meta.active {
            active_count += 1;
        } else {
            match meta.status.as_str() {
                "suspended" => suspended_count += 1,
                "takendown" => takendown_count += 1,
                "deactivated" => deactivated_count += 1,
                _ => {}
            }
        }
    }
    let repo_heads: BTreeMap<_, _> = match persistent.all_repo_heads() {
        Ok(heads) => heads,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "repository heads loading failed",
            )
        }
    };
    let blob_entries = match persistent.metadata().list_kv(TABLE_BLOB_META) {
        Ok(entries) => entries,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "blob metadata listing failed",
            )
        }
    };
    let mut blob_total_bytes = 0u64;
    for (_, bytes) in &blob_entries {
        let meta: BlobMeta = match serde_json::from_slice(bytes) {
            Ok(meta) => meta,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "blob metadata decoding failed",
                )
            }
        };
        blob_total_bytes = blob_total_bytes.saturating_add(meta.size);
    }
    let last_seq = match persistent.last_event_seq() {
        Ok(seq) => seq,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "firehose sequence reading failed",
            )
        }
    };
    let (firehose_enabled, subscriber_count, history_len) = match &core.event_bus {
        Some(bus) => (
            true,
            bus.subscriber_count() as u64,
            bus.history_len() as u64,
        ),
        None => (false, 0, 0),
    };
    let storage_stats = match persistent.inspect_stats() {
        Ok(stats) => stats,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "storage stats inspection failed",
            )
        }
    };
    let invite_entries = match persistent.metadata().list_kv(TABLE_INVITE_CODES) {
        Ok(entries) => entries,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invite codes listing failed",
            )
        }
    };
    let mut active_invites = 0u64;
    for (_, bytes) in &invite_entries {
        let record: InviteCodeRecord = match serde_json::from_slice(bytes) {
            Ok(record) => record,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "invite code decoding failed",
                )
            }
        };
        if !record.disabled && record.available > 0 {
            active_invites += 1;
        }
    }
    json_response(
        StatusCode::OK,
        &json!({
            "version": env!("CARGO_PKG_VERSION"),
            "accounts": {
                "total": accounts.len() as u64,
                "active": active_count,
                "suspended": suspended_count,
                "takendown": takendown_count,
                "deactivated": deactivated_count,
            },
            "repos": {
                "total": repo_heads.len() as u64,
            },
            "blobs": {
                "count": blob_entries.len() as u64,
                "totalBytes": blob_total_bytes,
            },
            "firehose": {
                "enabled": firehose_enabled,
                "lastSeq": last_seq,
                "subscriberCount": subscriber_count,
                "historyLen": history_len,
            },
            "storage": {
                "tableCount": storage_stats.table_names.len() as u64,
                "totalValueBytes": storage_stats.total_value_bytes,
            },
            "invites": {
                "required": core.admin_config.invite_code_required,
                "total": invite_entries.len() as u64,
                "active": active_invites,
            },
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_header(user: &str, pass: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let encoded = neco_base64::encode(format!("{user}:{pass}").as_bytes());
        headers.insert("authorization", format!("Basic {encoded}"));
        headers
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn require_admin_auth_fails_closed_when_unconfigured_or_invalid() {
        let unconfigured = AdminConfig::default();
        assert!(require_admin_auth(&basic_header("admin", "pw"), &unconfigured).is_err());

        let empty_pw = AdminConfig {
            password: Some(String::new()),
            invite_code_required: false,
        };
        assert!(require_admin_auth(&basic_header("admin", ""), &empty_pw).is_err());

        let configured = AdminConfig {
            password: Some("s3cr3t".to_owned()),
            invite_code_required: false,
        };
        assert!(require_admin_auth(&basic_header("admin", "s3cr3t"), &configured).is_ok());
        assert!(require_admin_auth(&basic_header("admin", "wrong"), &configured).is_err());
        assert!(require_admin_auth(&basic_header("other", "s3cr3t"), &configured).is_err());

        let mut bearer = HeaderMap::new();
        bearer.insert("authorization", "Bearer s3cr3t");
        assert!(require_admin_auth(&bearer, &configured).is_err());

        let mut lowercase_basic = HeaderMap::new();
        let encoded = neco_base64::encode(b"admin:s3cr3t");
        lowercase_basic.insert("Authorization", format!("basic {encoded}"));
        assert!(require_admin_auth(&lowercase_basic, &configured).is_ok());
    }
}
