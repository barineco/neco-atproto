// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};
use neco_atproto_server_core::http_host::{http::StatusCode, IntoResponse, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::account::transition_persistent_account;
use crate::account_lifecycle::{derive_status, AccountAction, AccountActor, SubjectStatusAttr};
use crate::builder::SharedState;
use crate::http::{method_as_str, query_param, rfc3339_now};
use crate::persistent_state::{PersistenceFailure, RepoHead};
use crate::storage_ports::{TABLE_ACCOUNTS, TABLE_BLOB_META, TABLE_INVITE_CODES, TABLE_REPO_HEADS};

use super::auth::{attach_optional_dpop_nonce, authenticate_admin_request, AdminActor};
use super::invite::{generate_invite_code, InviteLedger};
use super::paging::{page_by_did, parse_pagination};
use super::projection::{
    build_account_info_json, decode_stored_account_view, deduplicated_session_count,
};
use super::stats::build_server_stats;

struct AdminRequestInput {
    raw_query: Option<String>,
    body: Vec<u8>,
}

fn internal_server_error_response() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        [("content-type", "application/json")],
        b"{\"error\":\"InternalServerError\"}".to_vec(),
    )
        .into_response()
}

pub(crate) fn json_response_with<E, F>(
    status: StatusCode,
    body: &Value,
    encode: F,
) -> Result<Response, ServerFailure>
where
    F: FnOnce(&Value) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let bytes = encode(body).map_err(|source| {
        ServerFailure::new("json_response_with", "JSON response body").with_source(source)
    })?;
    Ok((status, [("content-type", "application/json")], bytes).into_response())
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    match json_response_with(status, body, serde_json::to_vec) {
        Ok(response) => response,
        Err(_err) => internal_server_error_response(),
    }
}

pub(crate) fn error_response(
    status: StatusCode,
    error: &str,
    message: impl Into<String>,
) -> Response {
    json_response(
        status,
        &json!({
            "error": error,
            "message": message.into(),
        }),
    )
}

pub(crate) fn auth_required_response() -> Response {
    error_response(
        StatusCode::UNAUTHORIZED,
        "AuthenticationRequired",
        "admin authentication required",
    )
}

pub(crate) fn internal_server_failure_response(failure: ServerFailure) -> Response {
    error_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "InternalServerError",
        failure.to_string(),
    )
}

fn store_read_failure(
    operation: &'static str,
    condition: &'static str,
    err: PersistenceFailure,
) -> ServerFailure {
    ServerFailure::new(operation, condition).with_source(err)
}

fn store_read_failure_response(
    operation: &'static str,
    condition: &'static str,
    err: PersistenceFailure,
) -> Response {
    internal_server_failure_response(store_read_failure(operation, condition, err))
}

fn bad_request_failure_response(failure: ServerFailure) -> Response {
    error_response(
        StatusCode::BAD_REQUEST,
        "InvalidRequest",
        failure.to_string(),
    )
}

fn run_admin_handler(
    req: Request,
    state: SharedState,
    handler: impl FnOnce(AdminRequestInput, &mut crate::core::PdsCore, &AdminActor) -> Response,
) -> Response {
    let method = method_as_str(req.method()).to_owned();
    let path = req.path().to_owned();
    let raw_query = req.raw_query().map(str::to_owned);
    let headers = req.headers().clone();
    let body = req.into_body();
    let mut core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "PDS state lock is poisoned",
            );
        }
    };
    let actor = match authenticate_admin_request(&headers, &method, &path, &body, &core) {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let input = AdminRequestInput { raw_query, body };
    let response = handler(input, &mut core, &actor);
    attach_optional_dpop_nonce(response, actor.dpop_nonce())
}

fn run_admin_store_handler(
    req: Request,
    state: SharedState,
    handler: impl FnOnce(AdminRequestInput, &crate::store_adapter::PdsStoreAdapter) -> Response,
) -> Response {
    let method = method_as_str(req.method()).to_owned();
    let path = req.path().to_owned();
    let raw_query = req.raw_query().map(str::to_owned);
    let headers = req.headers().clone();
    let body = req.into_body();
    let (store, dpop_nonce) = {
        let core = match state.lock() {
            Ok(core) => core,
            Err(_) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalServerError",
                    "PDS state lock is poisoned",
                );
            }
        };
        let actor = match authenticate_admin_request(&headers, &method, &path, &body, &core) {
            Ok(actor) => actor,
            Err(resp) => return resp,
        };
        (core.store.clone(), actor.dpop_nonce().map(str::to_owned))
    };
    let input = AdminRequestInput { raw_query, body };
    let response = handler(input, &store);
    attach_optional_dpop_nonce(response, dpop_nonce.as_deref())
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
        PdsContextError::ForbiddenWithSource(failure) => {
            error_response(StatusCode::from_u16(403), "Forbidden", failure.to_string())
        }
        PdsContextError::InvalidRequest(failure) => error_response(
            StatusCode::BAD_REQUEST,
            "InvalidRequest",
            failure.to_string(),
        ),
        PdsContextError::InvalidInviteCode(rejection) => error_response(
            StatusCode::BAD_REQUEST,
            "InvalidInviteCode",
            rejection.client_message(),
        ),
        PdsContextError::Unauthorized | PdsContextError::UnauthorizedWithSource(_) => {
            auth_required_response()
        }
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

pub(crate) fn handle_health_route(_req: Request, _state: SharedState) -> Response {
    handle_health()
}

pub(crate) fn handle_get_account_info(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, |input, core, _actor| {
        handle_get_account_info_inner(input, core)
    })
}

fn handle_get_account_info_inner(
    input: AdminRequestInput,
    core: &crate::core::PdsCore,
) -> Response {
    let Some(did_raw) = input
        .raw_query
        .as_deref()
        .and_then(|q| query_param(q, "did"))
    else {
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
        Err(err) => {
            return store_read_failure_response(
                "handle_get_account_info_inner",
                "account loading failed",
                err,
            )
        }
    };
    let view = match decode_stored_account_view(&account_bytes) {
        Ok(view) => view,
        Err(failure) => return internal_server_failure_response(failure),
    };
    let (rev, session_count) = match core.store.read(|tx_view| {
        let rev = tx_view
            .get_kv(TABLE_REPO_HEADS, did.as_str())?
            .map(|bytes| {
                serde_json::from_slice::<RepoHead>(&bytes)
                    .map(|head| head.revision)
                    .map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "decode repo head",
                            did.as_str(),
                            err,
                        )
                    })
            })
            .transpose()?;
        let session_count = deduplicated_session_count(tx_view, did.as_str());
        Ok::<_, PersistenceFailure>((rev, session_count))
    }) {
        Ok(Ok((rev, Ok(count)))) => (rev, count),
        Ok(Ok((_, Err(failure)))) => return internal_server_failure_response(failure),
        Ok(Err(err)) | Err(err) => {
            return store_read_failure_response(
                "handle_get_account_info_inner",
                "repository head loading failed",
                err,
            )
        }
    };
    json_response(
        StatusCode::OK,
        &build_account_info_json(&view, rev.as_deref(), session_count),
    )
}

pub(crate) fn handle_list_accounts(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, |input, core, _actor| {
        handle_list_accounts_inner(input, core)
    })
}

fn handle_list_accounts_inner(input: AdminRequestInput, core: &crate::core::PdsCore) -> Response {
    let (limit, cursor) = match parse_pagination(input.raw_query.as_deref()) {
        Ok(parsed) => parsed,
        Err(failure) => return bad_request_failure_response(failure),
    };
    let (accounts, repo_heads, mut session_counts) = match core.store.read(|view| {
        let accounts = view.list_kv(TABLE_ACCOUNTS)?;
        let raw_heads = view.list_kv(TABLE_REPO_HEADS)?;
        let mut repo_heads = BTreeMap::new();
        for (did, bytes) in raw_heads {
            let head: RepoHead = serde_json::from_slice(&bytes).map_err(|err| {
                PersistenceFailure::decode_with_source("decode repo head", &did, err)
            })?;
            repo_heads.insert(did, head);
        }
        let mut session_counts = BTreeMap::new();
        for (did, _) in &accounts {
            session_counts.insert(did.clone(), deduplicated_session_count(view, did));
        }
        Ok::<_, PersistenceFailure>((accounts, repo_heads, session_counts))
    }) {
        Ok(Ok(data)) => data,
        Ok(Err(err)) | Err(err) => {
            return store_read_failure_response(
                "handle_list_accounts_inner",
                "accounts loading failed",
                err,
            )
        }
    };
    let (filtered, next_cursor) = page_by_did(accounts, limit, cursor.as_deref());
    let mut items = Vec::with_capacity(filtered.len());
    for (did, bytes) in &filtered {
        let view = match decode_stored_account_view(bytes) {
            Ok(view) => view,
            Err(failure) => return internal_server_failure_response(failure),
        };
        let rev = repo_heads.get(did).map(|h| h.revision.as_str());
        let session_count = match session_counts.remove(did) {
            Some(Ok(count)) => count,
            Some(Err(failure)) => return internal_server_failure_response(failure),
            None => 0,
        };
        items.push(build_account_info_json(&view, rev, session_count));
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

pub(crate) fn handle_update_subject_status(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, handle_update_subject_status_inner)
}

fn handle_update_subject_status_inner(
    input_req: AdminRequestInput,
    core: &mut crate::core::PdsCore,
    actor: &AdminActor,
) -> Response {
    let input: UpdateSubjectStatusInput = match serde_json::from_slice(&input_req.body) {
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
    let capability = match actor.capability_identity() {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let observed_at = match rfc3339_now() {
        Ok(now) => now,
        Err(_err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "system clock before Unix epoch",
            )
        }
    };
    let action = AccountAction::SubjectStatus {
        takedown: input.takedown.map(|attr| SubjectStatusAttr {
            applied: attr.applied,
            reference: attr.reference,
        }),
        deactivated: input.deactivated.map(|attr| SubjectStatusAttr {
            applied: attr.applied,
            reference: attr.reference,
        }),
    };
    let admin_actor = AccountActor::Administrator {
        identity: capability,
    };
    let outcome =
        match transition_persistent_account(core, &did, action, &admin_actor, None, &observed_at) {
            Ok(outcome) => outcome,
            Err(err) => return map_transition_error(err),
        };
    let takedown = match &outcome.declaration.takedown {
        Some(reference) => StatusAttr {
            applied: true,
            reference: Some(reference.clone()),
        },
        None => StatusAttr {
            applied: false,
            reference: None,
        },
    };
    let deactivated = StatusAttr {
        applied: outcome.declaration.deactivation.is_some(),
        reference: None,
    };
    let takedown_json = match serde_json::to_value(takedown) {
        Ok(val) => val,
        Err(_err) => return internal_server_error_response(),
    };
    let deactivated_json = match serde_json::to_value(deactivated) {
        Ok(val) => val,
        Err(_err) => return internal_server_error_response(),
    };
    let response = json!({
        "subject": {
            "$type": "com.atproto.admin.defs#repoRef",
            "did": did.as_str(),
        },
        "takedown": takedown_json,
        "deactivated": deactivated_json,
    });
    json_response(StatusCode::OK, &response)
}

#[derive(Debug, Deserialize)]
struct UpdateAccountStatusInput {
    did: String,
    action: String,
}

pub(crate) fn handle_update_account_status(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, handle_update_account_status_inner)
}

fn handle_update_account_status_inner(
    input_req: AdminRequestInput,
    core: &mut crate::core::PdsCore,
    actor: &AdminActor,
) -> Response {
    let input: UpdateAccountStatusInput = match serde_json::from_slice(&input_req.body) {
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
    let capability = match actor.capability_identity() {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let observed_at = match rfc3339_now() {
        Ok(now) => now,
        Err(_err) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "system clock before Unix epoch",
            )
        }
    };
    let account_action = match input.action.as_str() {
        "activate" => AccountAction::Activate,
        "suspend" => AccountAction::Suspend,
        "takedown" => AccountAction::Takedown { reference: None },
        _ => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "action must be one of activate, suspend, takedown",
            )
        }
    };
    let admin_actor = AccountActor::Administrator {
        identity: capability,
    };
    let outcome = match transition_persistent_account(
        core,
        &did,
        account_action,
        &admin_actor,
        None,
        &observed_at,
    ) {
        Ok(outcome) => outcome,
        Err(err) => return map_transition_error(err),
    };
    let (active, status) = derive_status(&outcome.declaration);
    let status_wire = status.map_or("active", |s| s.as_wire());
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
    run_admin_store_handler(req, state, handle_create_invite_code_inner)
}

fn handle_create_invite_code_inner(
    input_req: AdminRequestInput,
    store: &crate::store_adapter::PdsStoreAdapter,
) -> Response {
    let input: CreateInviteCodeInput = match serde_json::from_slice(&input_req.body) {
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
    let mut candidates = Vec::with_capacity(8);
    for _ in 0..8 {
        match generate_invite_code() {
            Ok(value) => candidates.push(value),
            Err(failure) => return internal_server_failure_response(failure),
        }
    }
    let created_at = match rfc3339_now() {
        Ok(now) => now,
        Err(err) => {
            return internal_server_failure_response(err);
        }
    };
    let outcome = match InviteLedger::new(store).issue(
        candidates,
        input.use_count,
        for_account,
        created_at,
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            return internal_server_failure_response(
                ServerFailure::new("handle_create_invite_code", "invite code issuance failed")
                    .with_source(err),
            );
        }
    };
    let code = match outcome {
        crate::write_transaction::Outcome::Admit(code) => code,
        crate::write_transaction::Outcome::Refuse(_) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "invite code generation collided",
            );
        }
    };
    json_response(StatusCode::OK, &json!({ "code": code }))
}

pub(crate) fn handle_list_invite_codes(req: Request, state: SharedState) -> Response {
    run_admin_store_handler(req, state, |_input, store| {
        handle_list_invite_codes_inner(store)
    })
}

fn handle_list_invite_codes_inner(store: &crate::store_adapter::PdsStoreAdapter) -> Response {
    let records = match InviteLedger::new(store).list() {
        Ok(records) => records,
        Err(failure) => return internal_server_failure_response(failure),
    };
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
    run_admin_store_handler(req, state, handle_disable_invite_codes_inner)
}

fn handle_disable_invite_codes_inner(
    input_req: AdminRequestInput,
    store: &crate::store_adapter::PdsStoreAdapter,
) -> Response {
    let input: DisableInviteCodesInput = match serde_json::from_slice(&input_req.body) {
        Ok(input) => input,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
                "invalid disableInviteCodes JSON body",
            )
        }
    };
    let mut target_dids = Vec::with_capacity(input.accounts.len());
    for account in &input.accounts {
        match Did::new(account.clone()) {
            Ok(did) => target_dids.push(did),
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "InvalidRequest",
                    format!("invalid account did: {err}"),
                );
            }
        }
    }
    let outcome = match InviteLedger::new(store).disable(input.codes, input.accounts, target_dids) {
        Ok(outcome) => outcome,
        Err(err) => {
            return internal_server_failure_response(
                ServerFailure::new("handle_disable_invite_codes", "invite code update failed")
                    .with_source(err),
            );
        }
    };
    let disabled_count = match outcome {
        crate::write_transaction::Outcome::Admit(count) => count,
        crate::write_transaction::Outcome::Refuse(_) => 0,
    };
    json_response(StatusCode::OK, &json!({ "disabledCount": disabled_count }))
}

pub(crate) fn handle_list_repos(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, |input, core, _actor| {
        handle_list_repos_inner(input, core)
    })
}

fn handle_list_repos_inner(input: AdminRequestInput, core: &crate::core::PdsCore) -> Response {
    let (limit, cursor) = match parse_pagination(input.raw_query.as_deref()) {
        Ok(parsed) => parsed,
        Err(failure) => return bad_request_failure_response(failure),
    };
    let (accounts, repo_heads) = match core.store.read(|view| {
        let accounts = view.list_kv(TABLE_ACCOUNTS)?;
        let raw_heads = view.list_kv(TABLE_REPO_HEADS)?;
        let mut repo_heads = BTreeMap::new();
        for (did, bytes) in raw_heads {
            let head: RepoHead = serde_json::from_slice(&bytes).map_err(|err| {
                PersistenceFailure::decode_with_source("decode repo head", &did, err)
            })?;
            repo_heads.insert(did, head);
        }
        Ok::<_, PersistenceFailure>((accounts, repo_heads))
    }) {
        Ok(Ok(data)) => data,
        Ok(Err(err)) | Err(err) => {
            return store_read_failure_response(
                "handle_list_repos_inner",
                "repository heads loading failed",
                err,
            )
        }
    };
    let (filtered, next_cursor) = page_by_did(accounts, limit, cursor.as_deref());
    let mut repos = Vec::with_capacity(filtered.len());
    for (did, bytes) in &filtered {
        let view = match decode_stored_account_view(bytes) {
            Ok(view) => view,
            Err(failure) => return internal_server_failure_response(failure),
        };
        let head_entry = repo_heads.get(did);
        repos.push(json!({
            "did": view.did,
            "handle": view.handle,
            "head": head_entry.map(|h| h.commit_cid.as_str()),
            "rev": head_entry.map(|h| h.revision.as_str()),
            "active": view.active(),
            "status": view.wire_status(),
        }));
    }
    let mut body = json!({ "repos": repos });
    if let (Some(obj), Some(next)) = (body.as_object_mut(), next_cursor) {
        obj.insert("cursor".to_owned(), Value::String(next));
    }
    json_response(StatusCode::OK, &body)
}

pub(crate) fn handle_get_server_stats(req: Request, state: SharedState) -> Response {
    run_admin_handler(req, state, |_input, core, _actor| {
        handle_get_server_stats_inner(core)
    })
}

fn handle_get_server_stats_inner(core: &crate::core::PdsCore) -> Response {
    let (accounts, blob_entries, last_seq, storage_stats, invite_entries) =
        match core.store.read(|view| {
            let accounts = view.list_kv(TABLE_ACCOUNTS)?;
            let blob_entries = view.list_kv(TABLE_BLOB_META)?;
            let last_seq = view.last_seq()?;
            let storage_stats = view.inspect_stats()?;
            let invite_entries = view.list_kv(TABLE_INVITE_CODES)?;
            Ok::<_, PersistenceFailure>((
                accounts,
                blob_entries,
                last_seq,
                storage_stats,
                invite_entries,
            ))
        }) {
            Ok(Ok(data)) => data,
            Ok(Err(err)) | Err(err) => {
                return store_read_failure_response(
                    "handle_get_server_stats_inner",
                    "repository state lock failed",
                    err,
                )
            }
        };
    match build_server_stats(
        core,
        &accounts,
        &blob_entries,
        last_seq,
        storage_stats.table_names.len(),
        storage_stats.total_value_bytes,
        &invite_entries,
    ) {
        Ok(stats) => json_response(StatusCode::OK, &stats),
        Err(failure) => internal_server_failure_response(failure),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_json_response_failure_keeps_serde_source() {
        use std::error::Error;
        let failure = json_response_with(StatusCode::OK, &json!({}), |_body| {
            serde_json::from_str::<Vec<u8>>("not-json")
        })
        .err()
        .expect("injected encoder failure must fail");
        assert_eq!(failure.condition(), "JSON response body");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }

    #[test]
    fn store_read_failure_preserves_persistence_source() {
        use std::error::Error;
        let err = PersistenceFailure::decode("read accounts", "did:plc:test", "corrupt");
        let failure =
            store_read_failure("handle_list_accounts_inner", "accounts loading failed", err);
        assert_eq!(failure.condition(), "accounts loading failed");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<PersistenceFailure>())
            .is_some());
    }
}
