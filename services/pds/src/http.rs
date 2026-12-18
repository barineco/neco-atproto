//! HTTP request decoding and direct PDS operation dispatch.

use neco_atproto_server_core::context::{PdsContext, ServerFailure};
use neco_atproto_server_core::json::JsonValueExt;
use std::sync::{Arc, Mutex};

use neco_atproto_server_core::auth::{authorize_bearer_header, TokenValidator};
use neco_atproto_server_core::http_host::{IntoResponse, Request, Response};
use neco_atproto_server_core::xrpc_error_response;
use neco_atproto_xrpc::server::{AuthScope, XrpcErrorResponse};
use necoherence::exact_json::JsonValue;

use crate::core::PdsCore;
use crate::operations::{OperationError, PdsOperations};
use crate::routes::{XrpcRouteAuth, XrpcRouteSpec};

type SharedState = Arc<Mutex<PdsCore>>;

pub(crate) fn method_as_str(method: &neco_atproto_server_core::http_host::http::Method) -> &str {
    use neco_atproto_server_core::http_host::http::Method;
    match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
        Method::Delete => "DELETE",
        Method::Patch => "PATCH",
        Method::Head => "HEAD",
        Method::Options => "OPTIONS",
        Method::Other(other) => other.as_str(),
    }
}

fn dpop_authorization_token(
    headers: &neco_atproto_server_core::http_host::http::HeaderMap,
) -> Option<&str> {
    let header = headers.get(neco_atproto_server_core::http_host::http::header::AUTHORIZATION)?;
    if header
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dpop "))
    {
        header.get(5..).map(str::trim)
    } else {
        None
    }
}

fn dpop_proof_header(
    headers: &neco_atproto_server_core::http_host::http::HeaderMap,
) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("dpop"))
        .map(|(_, value)| value)
}

fn oauth_server_error_response(
    condition: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> Response {
    crate::oauth::http::oauth_error_response(
        &crate::oauth::OAuthAsError::new(500, "server_error", "dispatch_xrpc_request", condition)
            .with_source(source),
    )
}

fn attach_resource_server_dpop_nonce(
    response: Response,
    store: &crate::store_adapter::PdsStoreAdapter,
    now: u64,
) -> Response {
    match crate::oauth::dpop::issue_dpop_nonce(
        store,
        crate::oauth::dpop::DpopNonceNamespace::ResourceServer,
        now,
    ) {
        Ok(nonce) => crate::oauth::http::attach_header(response, "dpop-nonce", &nonce),
        Err(err) => crate::oauth::http::oauth_error_response(&err),
    }
}

pub(crate) fn dispatch_xrpc_request(
    route: XrpcRouteSpec,
    request: Request,
    state: SharedState,
    validator: &dyn TokenValidator,
) -> Response {
    let dpop_token = dpop_authorization_token(request.headers()).map(str::to_owned);
    let dpop_proof = dpop_proof_header(request.headers()).map(str::to_owned);

    if route.nsid == "com.atproto.server.createAccount" && dpop_token.is_none() {
        return dispatch_create_account(route, request, state, dpop_proof.is_some());
    }

    let mut core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            if dpop_token.is_some() {
                return crate::oauth::http::oauth_error_response(&crate::oauth::OAuthAsError::new(
                    500,
                    "server_error",
                    "dispatch_xrpc_request",
                    "PDS state lock is poisoned",
                ));
            }
            return xrpc_error_response(XrpcErrorResponse::new(
                500,
                Some("InternalServerError".to_owned()),
                Some("PDS state lock is poisoned".to_owned()),
            ));
        }
    };

    if let Some(access_token) = dpop_token {
        let pds_endpoint = core.pds_endpoint.clone();
        let now = match crate::api::pds_current_timestamp() {
            Ok(now) => now,
            Err(err) => return oauth_server_error_response("system clock before Unix epoch", err),
        };
        match route.auth {
            XrpcRouteAuth::Refresh => {
                let err = match crate::oauth::dpop::issue_dpop_nonce(
                    &core.store,
                    crate::oauth::dpop::DpopNonceNamespace::ResourceServer,
                    now,
                ) {
                    Ok(nonce) => crate::oauth::OAuthAsError::invalid_token(
                        "dispatch_xrpc_request",
                        "DPoP access tokens are not valid for refresh routes",
                    )
                    .with_dpop_nonce(nonce),
                    Err(err) => err,
                };
                return crate::oauth::http::oauth_error_response(&err);
            }
            XrpcRouteAuth::Access => {
                let expected_url = format!(
                    "{}{}",
                    crate::oauth::metadata::normalize_issuer_origin(&pds_endpoint),
                    request.path()
                );
                let method = method_as_str(request.method()).to_owned();
                let verified = match crate::oauth::service::authenticate_dpop_access_token(
                    &core.store,
                    &access_token,
                    dpop_proof.as_deref(),
                    &method,
                    &expected_url,
                    now,
                ) {
                    Ok(verified) => verified,
                    Err(err) => return crate::oauth::http::oauth_error_response(&err),
                };
                let response = dispatch_xrpc_request_inner(
                    route,
                    request,
                    &mut core,
                    validator,
                    Some((verified.did, access_token)),
                );
                return crate::oauth::http::attach_header(
                    response,
                    "dpop-nonce",
                    &verified.dpop_nonce,
                );
            }
            XrpcRouteAuth::None => {
                let response =
                    dispatch_xrpc_request_inner(route, request, &mut core, validator, None);
                return attach_resource_server_dpop_nonce(response, &core.store, now);
            }
        }
    }

    let response = dispatch_xrpc_request_inner(route, request, &mut core, validator, None);
    if dpop_proof.is_some() {
        let now = match crate::api::pds_current_timestamp() {
            Ok(now) => now,
            Err(err) => return oauth_server_error_response("system clock before Unix epoch", err),
        };
        return attach_resource_server_dpop_nonce(response, &core.store, now);
    }
    response
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn dispatch_create_account(
    route: XrpcRouteSpec,
    request: Request,
    state: SharedState,
    has_dpop_proof: bool,
) -> Response {
    use neco_atproto_server_core::context::PdsContextError;

    let (contracts, store, env, input) = {
        let mut core = match state.lock() {
            Ok(core) => core,
            Err(_) => {
                return xrpc_error_response(XrpcErrorResponse::new(
                    500,
                    Some("InternalServerError".to_owned()),
                    Some("PDS state lock is poisoned".to_owned()),
                ));
            }
        };
        let contracts = core.contracts.clone();
        let store = core.store.clone();
        let query = match crate::contract_transport::query_to_json(
            &contracts,
            route.nsid,
            request.raw_query(),
        ) {
            Ok(value) => value,
            Err(error) => return xrpc_error_response(error),
        };
        let params = match contracts.decode_params(route.nsid, query) {
            Ok(value) => value,
            Err(error) => return xrpc_error_response(contract_error("params", error, false)),
        };
        let body = request.into_body();
        let public_input = match parse_json_body(&body) {
            Ok(value) => value,
            Err(error) => return xrpc_error_response(error),
        };
        if let Err(error) = contracts.validate_port(route.nsid, "input", &public_input) {
            return xrpc_error_response(contract_error("input", error, false));
        }
        let normalized = match contracts.normalize_numbers(public_input) {
            Ok(value) => value,
            Err(error) => return xrpc_error_response(contract_error("input", error, false)),
        };
        let input = merge_objects(params, normalized);

        let has_migration_did = input
            .get("did")
            .and_then(JsonValue::as_str)
            .is_some_and(|value| !value.is_empty());
        if has_migration_did {
            let executed = {
                let mut operations = PdsOperations { pds: &mut *core };
                operations.execute(route.nsid, input)
            };
            if let Ok(value) = &executed {
                if let Some(did) = value
                    .get("did")
                    .and_then(JsonValue::as_str)
                    .and_then(|value| neco_atproto_core::Did::new(value).ok())
                {
                    crate::hosting_routes::record_create_account(&mut core, &did, true);
                }
            }
            let response = match executed {
                Ok(value) => operation_response(route, &contracts, value),
                Err(error) => xrpc_error_response(operation_error_response(error)),
            };
            drop(core);
            if has_dpop_proof {
                let now = match crate::api::pds_current_timestamp() {
                    Ok(now) => now,
                    Err(err) => {
                        return oauth_server_error_response("system clock before Unix epoch", err)
                    }
                };
                return attach_resource_server_dpop_nonce(response, &store, now);
            }
            return response;
        }

        let env = match core.plc_genesis_env() {
            Ok(env) => env,
            Err(err) => return xrpc_error_response(operation_error_response(OperationError(err))),
        };
        (contracts, store, env, input)
    };

    let finish = |response: Response| -> Response {
        if has_dpop_proof {
            let now = match crate::api::pds_current_timestamp() {
                Ok(now) => now,
                Err(err) => {
                    return oauth_server_error_response("system clock before Unix epoch", err)
                }
            };
            return attach_resource_server_dpop_nonce(response, &store, now);
        }
        response
    };

    let error_out = |err: PdsContextError| -> Response {
        finish(xrpc_error_response(operation_error_response(
            OperationError(err),
        )))
    };

    let req_str = |field: &'static str| -> Result<String, PdsContextError> {
        input
            .get(field)
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("dispatch_create_account", "required input field is absent")
                        .with_subject(field),
                )
            })
    };
    let handle_raw = match req_str("handle") {
        Ok(value) => value,
        Err(err) => return error_out(err),
    };
    let password = match req_str("password") {
        Ok(value) => value,
        Err(err) => return error_out(err),
    };
    let email = input
        .get("email")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let invite_code = input
        .get("inviteCode")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let handle = match neco_atproto_core::Handle::new(&handle_raw) {
        Ok(handle) => handle,
        Err(cause) => {
            return error_out(PdsContextError::InvalidRequest(
                ServerFailure::new("dispatch_create_account", "invalid handle")
                    .with_subject(cause.input())
                    .with_source(cause),
            ));
        }
    };

    let mut prepared =
        match crate::core::prepare_plc_genesis(&env, &handle, &password, email, invite_code) {
            Ok(prepared) => prepared,
            Err(err) => return error_out(err),
        };

    match crate::core::submit_plc_genesis(&env, &mut prepared, false) {
        Ok(crate::core::SubmitPlcGenesisOutcome::Ready) => {}
        Ok(crate::core::SubmitPlcGenesisOutcome::PermanentlyRejected { did, status, .. }) => {
            return error_out(PdsContextError::Internal(
                ServerFailure::new(
                    "dispatch_create_account",
                    "PLC genesis rejected by directory",
                )
                .with_subject(format!("{} (status {status})", did.as_str())),
            ));
        }
        Err(err) => return error_out(err),
    }

    let manager = {
        let mut core = match state.lock() {
            Ok(core) => core,
            Err(_) => {
                return finish(xrpc_error_response(XrpcErrorResponse::new(
                    500,
                    Some("InternalServerError".to_owned()),
                    Some("PDS state lock is poisoned".to_owned()),
                )));
            }
        };
        let repo = match core.get_or_create_repo(&prepared.did) {
            Ok(repo) => repo,
            Err(err) => return error_out(err),
        };
        repo.state.commit_manager().clone()
    };

    let repository = match crate::core::commit_account_creation(&env, &prepared, manager) {
        Ok(repository) => repository,
        Err(err) => return error_out(err),
    };

    let (access_jwt, refresh_jwt) = {
        let mut core = match state.lock() {
            Ok(core) => core,
            Err(_) => {
                return finish(xrpc_error_response(XrpcErrorResponse::new(
                    500,
                    Some("InternalServerError".to_owned()),
                    Some("PDS state lock is poisoned".to_owned()),
                )));
            }
        };
        if let Err(err) = core.get_or_create_repo(&prepared.did).map(|repo| {
            repo.state
                .restore_commit_manager(repository.manager.clone())
        }) {
            return error_out(err);
        }
        if let Err(err) =
            crate::account_creation::publish(&core, &prepared.did, &prepared.handle, &repository)
        {
            return error_out(err);
        }
        let tokens = match core.issue_session_pair_for_did_str(prepared.did.as_str()) {
            Ok(tokens) => tokens,
            Err(err) => return error_out(err),
        };
        crate::hosting_routes::record_create_account(&mut core, &prepared.did, true);
        tokens
    };

    let output = JsonValue::Obj(vec![
        (
            "did".to_owned(),
            JsonValue::Str(prepared.did.as_str().to_owned()),
        ),
        (
            "handle".to_owned(),
            JsonValue::Str(prepared.handle.as_str().to_owned()),
        ),
        ("accessJwt".to_owned(), JsonValue::Str(access_jwt)),
        ("refreshJwt".to_owned(), JsonValue::Str(refresh_jwt)),
    ]);
    finish(operation_response(route, &contracts, output))
}

fn dispatch_xrpc_request_inner(
    route: XrpcRouteSpec,
    mut request: Request,
    core: &mut PdsCore,
    validator: &dyn TokenValidator,
    dpop_actor: Option<(String, String)>,
) -> Response {
    let headers = request.headers().clone();
    let contracts = core.contracts.clone();
    let query =
        match crate::contract_transport::query_to_json(&contracts, route.nsid, request.raw_query())
        {
            Ok(value) => value,
            Err(error) => return xrpc_error_response(error),
        };
    let params = match contracts.decode_params(route.nsid, query) {
        Ok(value) => value,
        Err(error) => return xrpc_error_response(contract_error("params", error, false)),
    };
    let mut repository_import = request.take_repository_import();
    let body = request.into_body();
    if route.nsid == "com.atproto.repo.importRepo" {
        let content_length = headers
            .get(neco_atproto_server_core::http_host::http::header::CONTENT_LENGTH)
            .and_then(|value| value.parse::<usize>().ok());
        let content_type = headers
            .get(neco_atproto_server_core::http_host::http::header::CONTENT_TYPE)
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        let streamed_length = repository_import.as_ref().map(|body| body.len());
        if content_length != streamed_length
            || streamed_length.is_none_or(|len| len > crate::inactive_import::MAX_IMPORT_BYTES)
            || content_type != Some("application/vnd.ipld.car")
        {
            return xrpc_error_response(XrpcErrorResponse::new(
                400,
                Some("InvalidRequest".to_owned()),
                Some(
                    "input $: bounded application/vnd.ipld.car Content-Length is required"
                        .to_owned(),
                ),
            ));
        }
    }
    let upload_media_type = route.nsid.eq("com.atproto.repo.uploadBlob").then(|| {
        headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.split(';').next().unwrap_or(value).trim())
            .filter(|value| !value.is_empty())
            .unwrap_or("application/octet-stream")
            .to_owned()
    });
    let (binary_body, json_body) = if route.nsid == "com.atproto.repo.uploadBlob" {
        (Some(body), None)
    } else if route.nsid == "com.atproto.repo.importRepo" {
        (None, None)
    } else {
        (None, Some(body))
    };
    let mut bearer_did = None;
    let mut authenticated_token: Option<String> = None;
    let is_dpop_actor = dpop_actor.is_some();
    let mut lifecycle_actor = None;
    let mut input = match route.nsid {
        "com.atproto.repo.uploadBlob" => JsonValue::Obj(vec![
            (
                "blob".to_owned(),
                JsonValue::Obj(vec![(
                    "$bytes".to_owned(),
                    JsonValue::Str(necoherence::semantic_codegen_runtime::base64_encode(
                        &neco_atproto_server_core::dag_cbor::atproto_bytes_policy(),
                        binary_body.as_deref().unwrap_or_default(),
                    )),
                )]),
            ),
            (
                "mimeType".to_owned(),
                JsonValue::Str(
                    upload_media_type
                        .as_deref()
                        .unwrap_or("application/octet-stream")
                        .to_owned(),
                ),
            ),
        ]),
        _ => JsonValue::Null,
    };
    let public_input = if binary_body.is_some() || route.nsid == "com.atproto.repo.importRepo" {
        let mime = upload_media_type
            .as_deref()
            .unwrap_or("application/vnd.ipld.car");
        if let Err(error) = contracts.validate_raw(route.nsid, "input", mime) {
            return xrpc_error_response(contract_error("input", error, false));
        }
        None
    } else {
        let bytes = json_body.as_deref().unwrap_or_default();
        let value = if contracts.port_is_unit(route.nsid, "input") {
            if !bytes.is_empty() {
                return xrpc_error_response(contract_error(
                    "input",
                    crate::contracts::ContractValueFailure::Declaration(
                        "empty HTTP body is required".to_owned(),
                    ),
                    false,
                ));
            }
            JsonValue::Null
        } else {
            match parse_json_body(bytes) {
                Ok(value) => value,
                Err(error) => return xrpc_error_response(error),
            }
        };
        if let Err(error) = contracts.validate_port(route.nsid, "input", &value) {
            return xrpc_error_response(contract_error("input", error, false));
        }
        match contracts.normalize_numbers(value) {
            Ok(value) => Some(value),
            Err(error) => return xrpc_error_response(contract_error("input", error, false)),
        }
    };
    input = if binary_body.is_some() {
        input
    } else {
        merge_objects(params, public_input.unwrap_or(JsonValue::Null))
    };

    if let Some(required_auth) = RequiredRouteAuth::from_route_auth(route.auth) {
        let (auth_did, auth_token) = if let Some((did, token)) = dpop_actor {
            (did, Some(token))
        } else {
            let hold_validator = crate::builder::DeactivateAccountValidator {
                token_issuer: &core.token_issuer,
                store: &core.store,
            };
            let active_validator: &dyn TokenValidator = if matches!(
                route.nsid,
                "com.atproto.server.deactivateAccount" | "com.atproto.server.activateAccount"
            ) {
                &hold_validator
            } else {
                validator
            };
            let auth = match authorize_bearer_header(
                active_validator,
                headers.get(neco_atproto_server_core::http_host::http::header::AUTHORIZATION),
            ) {
                Ok(auth) => auth,
                Err(error) => return xrpc_error_response(error),
            };
            if !required_auth.accepts_scope(auth.scope) {
                return xrpc_error_response(XrpcErrorResponse::new(
                    401,
                    Some("InvalidToken".to_owned()),
                    Some("token scope does not match the route".to_owned()),
                ));
            }
            (auth.did, bearer_token(&headers))
        };
        bearer_did = Some(auth_did.clone());
        authenticated_token = auth_token.clone();
        if let Some(token) = auth_token {
            if is_account_lifecycle(route.nsid) {
                let did = match neco_atproto_core::Did::new(&auth_did) {
                    Ok(did) => did,
                    Err(err) => {
                        return xrpc_error_response(
                            XrpcErrorResponse::new(
                                401,
                                Some("InvalidToken".to_owned()),
                                Some("token DID is invalid".to_owned()),
                            )
                            .with_source(err),
                        )
                    }
                };
                lifecycle_actor = Some(VerifiedAccountActor {
                    did,
                    token: token.clone(),
                });
            } else {
                insert_field(&mut input, "did", JsonValue::Str(auth_did));
                insert_field(
                    &mut input,
                    required_auth.token_field_name(),
                    JsonValue::Str(token),
                );
            }
        }
    }

    if route.nsid == "com.atproto.server.getSession" && is_dpop_actor {
        let Some(did) = bearer_did.clone() else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("session DID is absent".to_owned()),
            ));
        };
        return match core.get_session_account_json(&JsonValue::Obj(vec![(
            "did".to_owned(),
            JsonValue::Str(did),
        )])) {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if let Some(action) = classify_did_signing_action(route.nsid) {
        let did = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok());
        let result = match action {
            DidSigningAction::ReserveSigningKey => {
                crate::hosting_routes::reserve_signing_key(core, &input)
            }
            DidSigningAction::GetRecommendedDidCredentials => match did {
                Some(did) => crate::hosting_routes::get_recommended_did_credentials(core, &did),
                None => Err(did_action_did_absent()),
            },
            DidSigningAction::RequestPlcOperationSignature => match did {
                Some(did) => crate::hosting_routes::request_plc_operation_signature(core, &did),
                None => Err(did_action_did_absent()),
            },
            DidSigningAction::SignPlcOperation => match did {
                Some(did) => crate::hosting_routes::sign_plc_operation(core, &did, &input),
                None => Err(did_action_did_absent()),
            },
            DidSigningAction::SubmitPlcOperation => match did {
                Some(did) => crate::hosting_routes::submit_plc_operation(core, &did, &input),
                None => Err(did_action_did_absent()),
            },
        };
        return match result {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) if route.nsid.starts_with("com.atproto.identity.") => {
                xrpc_error_response(identity_operation_error_response(OperationError(error)))
            }
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if route.nsid == "com.atproto.repo.importRepo" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("repository DID is absent".to_owned()),
            ));
        };
        let Some(import_stream) = repository_import.as_mut() else {
            return xrpc_error_response(XrpcErrorResponse::new(
                400,
                Some("InvalidRequest".to_owned()),
                Some(
                    "input $: bounded application/vnd.ipld.car Content-Length is required"
                        .to_owned(),
                ),
            ));
        };
        let content_length = import_stream.len();
        let result = crate::inactive_import::import_repository_reader(
            core,
            &did,
            import_stream,
            content_length,
        );
        let ok = result.is_ok();
        crate::hosting_routes::record_import_repo(core, &did, content_length, ok);
        return match result {
            Ok(_) => operation_response(route, &contracts, JsonValue::Obj(Vec::new())),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(
                neco_atproto_server_core::context::PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_xrpc_request_inner",
                        "inactive repository import failed",
                    )
                    .with_source(error),
                ),
            ))),
        };
    }
    if route.nsid == "com.atproto.repo.listMissingBlobs" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("repository DID is absent".to_owned()),
            ));
        };
        let limit = match input.get("limit") {
            None => None,
            Some(value) => match value
                .as_str()
                .and_then(|value| value.parse::<usize>().ok())
                .or_else(|| value.as_u64().and_then(|value| usize::try_from(value).ok()))
            {
                Some(limit) => Some(limit),
                None => {
                    return xrpc_error_response(operation_error_response(OperationError(
                        neco_atproto_server_core::context::PdsContextError::InvalidRequest(
                            ServerFailure::new(
                                "dispatch_xrpc_request_inner",
                                "missing blob limit is invalid",
                            ),
                        ),
                    )))
                }
            },
        };
        let cursor = match input.get("cursor") {
            None => None,
            Some(value) => match value.as_str().filter(|value| !value.is_empty()) {
                Some(cursor) => Some(cursor),
                None => {
                    return xrpc_error_response(operation_error_response(OperationError(
                        neco_atproto_server_core::context::PdsContextError::InvalidRequest(
                            ServerFailure::new(
                                "dispatch_xrpc_request_inner",
                                "missing blob cursor is invalid",
                            ),
                        ),
                    )))
                }
            },
        };
        let page = crate::inactive_import::list_missing_blobs(core, &did, cursor, limit);
        crate::hosting_routes::record_list_missing_blobs(core, &did, page.is_ok());
        return match page {
            Ok(page) => operation_response(
                route,
                &contracts,
                crate::inactive_import::missing_blob_page_json(page),
            ),
            Err(error) => {
                use crate::inactive_import::InactiveImportFailure;
                use neco_atproto_server_core::context::PdsContextError;
                let (invalid_request, condition, subject) = match &error {
                    InactiveImportFailure::LimitInvalid => (
                        true,
                        "missing blob limit must be between 1 and 1000",
                        limit.map(|value| value.to_string()),
                    ),
                    InactiveImportFailure::CursorInvalid { .. } => (
                        true,
                        "missing blob cursor is invalid",
                        cursor.map(str::to_owned),
                    ),
                    _ => (false, "missing blob listing failed", None),
                };
                let mut failure = ServerFailure::new("dispatch_xrpc_request_inner", condition);
                if let Some(subject) = subject {
                    failure = failure.with_subject(subject);
                }
                let failure = failure.with_source(error);
                let error = if invalid_request {
                    PdsContextError::InvalidRequest(failure)
                } else {
                    PdsContextError::Internal(failure)
                };
                xrpc_error_response(operation_error_response(OperationError(error)))
            }
        };
    }
    if route.nsid == "com.atproto.repo.uploadBlob" {
        if let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
            .filter(|did| crate::inactive_import::is_inactive_account(core, did))
        {
            let bytes = binary_body.as_deref().unwrap_or_default();
            let blob = crate::inactive_import::upload_inactive_blob(core, &did, bytes);
            crate::hosting_routes::record_upload_blob(core, &did, bytes.len(), blob.is_ok());
            return match blob {
                Ok(cid) => operation_response(
                    route,
                    &contracts,
                    JsonValue::Obj(vec![(
                        "blob".to_owned(),
                        JsonValue::Obj(vec![
                            ("$type".to_owned(), JsonValue::Str("blob".to_owned())),
                            (
                                "ref".to_owned(),
                                JsonValue::Obj(vec![(
                                    "$link".to_owned(),
                                    JsonValue::Str(cid.as_str().to_owned()),
                                )]),
                            ),
                            (
                                "mimeType".to_owned(),
                                JsonValue::Str(
                                    upload_media_type
                                        .as_deref()
                                        .unwrap_or("application/octet-stream")
                                        .to_owned(),
                                ),
                            ),
                            ("size".to_owned(), JsonValue::Int((bytes.len()).into())),
                        ]),
                    )]),
                ),
                Err(error) => xrpc_error_response(operation_error_response(OperationError(
                    neco_atproto_server_core::context::PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_xrpc_request_inner",
                            "inactive blob upload failed",
                        )
                        .with_source(error),
                    ),
                ))),
            };
        }
    }
    if route.nsid == "app.bsky.actor.getPreferences" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("account DID is absent".to_owned()),
            ));
        };
        return match crate::preferences::get(&core.store, &did) {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if route.nsid == "app.bsky.actor.putPreferences" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("account DID is absent".to_owned()),
            ));
        };
        let Some(preferences) = input
            .get("preferences")
            .filter(|value| value.as_array().is_some())
            .cloned()
        else {
            return xrpc_error_response(operation_error_response(OperationError(
                neco_atproto_server_core::context::PdsContextError::InvalidRequest(
                    ServerFailure::new("dispatch_xrpc_request_inner", "preferences are absent"),
                ),
            )));
        };
        return match crate::account::store_preferences(core, &did, preferences) {
            Ok(()) => operation_response(route, &contracts, JsonValue::Obj(Vec::new())),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if is_repository_write(route.nsid) {
        let bearer = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok());
        let repository = input
            .get("repo")
            .and_then(JsonValue::as_str)
            .and_then(|value| neco_atproto_core::Did::new(value).ok());
        let actor_capability_identity = match authenticated_token.as_deref() {
            Some(token) if is_dpop_actor => {
                match crate::oauth::service::oauth_capability_identity(token) {
                    Ok(identity) => Some(identity),
                    Err(error) => {
                        return xrpc_error_response(operation_error_response(OperationError(
                            neco_atproto_server_core::context::PdsContextError::Internal(
                                ServerFailure::new(
                                    "dispatch_xrpc_request_inner",
                                    "token digest failed",
                                )
                                .with_source(error),
                            ),
                        )));
                    }
                }
            }
            Some(token) => match crate::core::session_store_key(token) {
                Ok(identity) => Some(identity),
                Err(error) => {
                    return xrpc_error_response(operation_error_response(OperationError(
                        crate::content_hash::internal("token digest failed")(error),
                    )));
                }
            },
            None => None,
        };
        match (bearer, repository, actor_capability_identity) {
            (Some(bearer), Some(repository), Some(actor_capability_identity)) => {
                if let Err(err) = core.authorize_repository_write(
                    &bearer,
                    &repository,
                    &actor_capability_identity,
                ) {
                    return xrpc_error_response(
                        XrpcErrorResponse::new(
                            403,
                            Some("Forbidden".to_owned()),
                            Some("repository authority verification rejected the write".to_owned()),
                        )
                        .with_source(err),
                    );
                }
            }
            _ => {
                return xrpc_error_response(XrpcErrorResponse::new(
                    400,
                    Some("InvalidRequest".to_owned()),
                    Some("repository DID is required".to_owned()),
                ));
            }
        }
    }
    let public_sync_field = match route.nsid {
        "com.atproto.repo.getRecord" => Some("repo"),
        "com.atproto.sync.getRepo" | "com.atproto.sync.getBlob" | "com.atproto.sync.getRecord" => {
            Some("did")
        }
        _ => None,
    };
    let public_sync = if let Some(field) = public_sync_field {
        let subject = input
            .get(field)
            .and_then(JsonValue::as_str)
            .and_then(|value| {
                neco_atproto_core::Did::new(value).ok().or_else(|| {
                    core.store
                        .resolve_handle(value)
                        .ok()
                        .and_then(|dids| dids.into_iter().next())
                        .and_then(|did| neco_atproto_core::Did::new(did).ok())
                })
            });
        let subject = match subject {
            Some(subject) => subject,
            None => {
                return xrpc_error_response(XrpcErrorResponse::new(
                    400,
                    Some("InvalidRequest".to_owned()),
                    Some("public repository DID is required".to_owned()),
                ))
            }
        };
        let grant = match crate::account::authorize_persistent_public_sync(core, &subject) {
            Ok(grant) => grant,
            Err(err) => {
                return xrpc_error_response(
                    XrpcErrorResponse::new(
                        403,
                        Some("Forbidden".to_owned()),
                        Some("public synchronization is unavailable".to_owned()),
                    )
                    .with_source(err),
                )
            }
        };
        Some((subject, grant))
    } else {
        None
    };
    if is_account_lifecycle(route.nsid) {
        let Some(actor) = lifecycle_actor else {
            return xrpc_error_response(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("verified account actor is absent".to_owned()),
            ));
        };
        let outcome = dispatch_account_lifecycle(core, route.nsid, &input, &actor);
        crate::hosting_routes::record_account_lifecycle(
            core,
            route.nsid,
            &actor.did,
            outcome.is_ok(),
        );
        return match outcome {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if let Some((subject, grant)) = &public_sync {
        if let Err(err) = crate::account::consume_persistent_public_sync(core, subject, grant) {
            return xrpc_error_response(
                XrpcErrorResponse::new(
                    403,
                    Some("Forbidden".to_owned()),
                    Some("public synchronization grant is stale".to_owned()),
                )
                .with_source(err),
            );
        }
    }
    let executed = {
        let mut operations = PdsOperations { pds: core };
        operations.execute(route.nsid, input)
    };
    if route.nsid == "com.atproto.server.createAccount" {
        if let Ok(value) = &executed {
            if let Some(did) = value
                .get("did")
                .and_then(JsonValue::as_str)
                .and_then(|value| neco_atproto_core::Did::new(value).ok())
            {
                crate::hosting_routes::record_create_account(core, &did, true);
            }
        }
    }
    match executed {
        Ok(value) => operation_response(route, &contracts, value),
        Err(error) => xrpc_error_response(operation_error_response(error)),
    }
}

fn is_repository_write(nsid: &str) -> bool {
    matches!(
        nsid,
        "com.atproto.repo.createRecord"
            | "com.atproto.repo.putRecord"
            | "com.atproto.repo.deleteRecord"
            | "com.atproto.repo.applyWrites"
    )
}

#[derive(Clone, Copy)]
enum RequiredRouteAuth {
    Access,
    Refresh,
}

impl RequiredRouteAuth {
    fn from_route_auth(auth: XrpcRouteAuth) -> Option<Self> {
        match auth {
            XrpcRouteAuth::Access => Some(Self::Access),
            XrpcRouteAuth::Refresh => Some(Self::Refresh),
            XrpcRouteAuth::None => None,
        }
    }

    fn accepts_scope(self, scope: AuthScope) -> bool {
        matches!(
            (self, scope),
            (Self::Access, AuthScope::Full) | (Self::Refresh, AuthScope::Transitional)
        )
    }

    fn token_field_name(self) -> &'static str {
        match self {
            Self::Access => "access-jwt",
            Self::Refresh => "refresh-jwt",
        }
    }
}

enum DidSigningAction {
    ReserveSigningKey,
    GetRecommendedDidCredentials,
    RequestPlcOperationSignature,
    SignPlcOperation,
    SubmitPlcOperation,
}

fn classify_did_signing_action(nsid: &str) -> Option<DidSigningAction> {
    match nsid {
        "com.atproto.server.reserveSigningKey" => Some(DidSigningAction::ReserveSigningKey),
        "com.atproto.identity.getRecommendedDidCredentials" => {
            Some(DidSigningAction::GetRecommendedDidCredentials)
        }
        "com.atproto.identity.requestPlcOperationSignature" => {
            Some(DidSigningAction::RequestPlcOperationSignature)
        }
        "com.atproto.identity.signPlcOperation" => Some(DidSigningAction::SignPlcOperation),
        "com.atproto.identity.submitPlcOperation" => Some(DidSigningAction::SubmitPlcOperation),
        _ => None,
    }
}

fn did_action_did_absent() -> neco_atproto_server_core::context::PdsContextError {
    neco_atproto_server_core::context::PdsContextError::Unauthorized
}

fn is_account_lifecycle(nsid: &str) -> bool {
    matches!(
        nsid,
        "com.atproto.server.activateAccount"
            | "com.atproto.server.deactivateAccount"
            | "com.atproto.server.deleteAccount"
            | "com.atproto.server.checkAccountStatus"
            | "com.atproto.server.requestAccountDelete"
    )
}

enum AccountLifecycleCommand {
    Activate,
    Deactivate {
        delete_after: Option<String>,
    },
    Delete {
        did: neco_atproto_core::Did,
        password: String,
        token: String,
    },
    Check,
    RequestDelete,
}

struct VerifiedAccountActor {
    did: neco_atproto_core::Did,
    token: String,
}

fn decode_account_lifecycle(
    nsid: &str,
    input: &JsonValue,
) -> Result<AccountLifecycleCommand, neco_atproto_server_core::context::PdsContextError> {
    use neco_atproto_server_core::context::PdsContextError;

    Ok(match nsid {
        "com.atproto.server.activateAccount" => AccountLifecycleCommand::Activate,
        "com.atproto.server.deactivateAccount" => {
            let delete_after = input
                .get("deleteAfter")
                .and_then(JsonValue::as_str)
                .map(str::to_owned);
            AccountLifecycleCommand::Deactivate { delete_after }
        }
        "com.atproto.server.deleteAccount" => {
            let string = |name: &str| {
                input
                    .get(name)
                    .and_then(JsonValue::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        PdsContextError::InvalidRequest(
                            ServerFailure::new(
                                "decode_account_lifecycle",
                                "required lifecycle string is absent",
                            )
                            .with_subject(name),
                        )
                    })
            };
            let did = neco_atproto_core::Did::new(string("did")?).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("decode_account_lifecycle", "invalid did")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?;
            let password = string("password")?;
            let token = string("token")?;
            if password.is_empty() || token.is_empty() {
                return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                    "decode_account_lifecycle",
                    "password and token are required",
                )));
            }
            AccountLifecycleCommand::Delete {
                did,
                password,
                token,
            }
        }
        "com.atproto.server.checkAccountStatus" => AccountLifecycleCommand::Check,
        "com.atproto.server.requestAccountDelete" => AccountLifecycleCommand::RequestDelete,
        _ => {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "decode_account_lifecycle",
                "unknown lifecycle route",
            )))
        }
    })
}

fn dispatch_account_lifecycle(
    core: &mut PdsCore,
    nsid: &str,
    input: &JsonValue,
    actor: &VerifiedAccountActor,
) -> Result<JsonValue, neco_atproto_server_core::context::PdsContextError> {
    use neco_atproto_server_core::context::PdsContextError;

    let command = decode_account_lifecycle(nsid, input)?;
    let did = actor.did.clone();
    match command {
        AccountLifecycleCommand::Check => {
            let account_bytes = core
                .store
                .get_account_by_did(did.as_str())
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("dispatch_account_lifecycle", "account loading failed")
                            .with_source(error),
                    )
                })?
                .ok_or(PdsContextError::NotFound)?;
            let account = PdsCore::decode_account_bytes(&account_bytes)?;
            let availability = account.availability;
            let (head, private_state_values, valid_did) = core
                .store
                .read(|view| {
                    let head = view
                        .get_kv(crate::storage_ports::TABLE_REPO_HEADS, did.as_str())?
                        .map(|bytes| {
                            serde_json::from_slice::<crate::persistent_state::RepoHead>(&bytes)
                                .map_err(|err| {
                                    crate::persistent_state::PersistenceFailure::decode_with_source(
                                        "decode repo head",
                                        did.as_str(),
                                        err,
                                    )
                                })
                        })
                        .transpose()?;
                    let private_state_values =
                        view.list_session_hashes_for_did(did.as_str())?.len();
                    let valid_did = neco_atproto_core::Did::new(did.as_str()).is_ok()
                        && view
                            .get_kv(crate::storage_ports::TABLE_DID_DOC_RECEIPTS, did.as_str())?
                            .is_some();
                    Ok::<_, crate::persistent_state::PersistenceFailure>((
                        head,
                        private_state_values,
                        valid_did,
                    ))
                })
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "repository state lock failed",
                        )
                        .with_source(error),
                    )
                })?
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "repository head reading failed",
                        )
                        .with_source(error),
                    )
                })?;
            let head = head.ok_or(PdsContextError::NotFound)?;
            let shared_blocks = core.store.shared_blocks().map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "repository state lock failed",
                    )
                    .with_source(error),
                )
            })?;
            let commit_cid = neco_atproto_core::Cid::new(&head.commit_cid).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "repository head commit CID is invalid",
                    )
                    .with_source(error),
                )
            })?;
            let commit_bytes =
                neco_atproto_repo::blockstore::BlockStore::read_block(&shared_blocks, &commit_cid)
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "repository commit reading failed",
                            )
                            .with_source(error),
                        )
                    })?
                    .ok_or(PdsContextError::NotFound)?;
            let commit = neco_atproto_repo::CommitData::decode(&commit_bytes).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "repository commit decoding failed",
                    )
                    .with_source(error),
                )
            })?;
            let entries = neco_atproto_repo::mst::MstWalker::new(
                &shared_blocks,
                &neco_atproto_repo::DagCborMstDecoder,
            )
            .list_by_prefix(commit.data(), "", None, None)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("dispatch_account_lifecycle", "repository MST walk failed")
                        .with_source(error),
                )
            })?;
            let indexed_records = entries.len();
            let mut expected_blob_cids = std::collections::BTreeSet::new();
            for (_, record_cid) in &entries {
                let Some(record_bytes) = neco_atproto_repo::blockstore::BlockStore::read_block(
                    &shared_blocks,
                    record_cid,
                )
                .map_err(|err| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "repository record block read failed",
                        )
                        .with_source(err),
                    )
                })?
                else {
                    continue;
                };
                let record_value = neco_atproto_server_core::dag_cbor::decode_record(&record_bytes)
                    .map_err(|err| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "repository record DAG-CBOR decoding failed",
                            )
                            .with_source(err),
                        )
                    })?;
                collect_standard_blob_cids(&record_value, &mut expected_blob_cids);
            }
            let mut imported_blobs = 0usize;
            for cid in &expected_blob_cids {
                if core.store.has_blob(cid).map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "blob existence check failed",
                        )
                        .with_source(error),
                    )
                })? {
                    imported_blobs += 1;
                }
            }
            let repo_blocks = crate::persistent_state::count_reachable_blocks(
                &shared_blocks,
                &commit_cid,
                commit.data(),
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "repository block count failed",
                    )
                    .with_source(error),
                )
            })?;
            Ok(JsonValue::Obj(vec![
                (
                    "activated".to_owned(),
                    JsonValue::Bool(availability.is_available()),
                ),
                ("validDid".to_owned(), JsonValue::Bool(valid_did)),
                (
                    "repoCommit".to_owned(),
                    JsonValue::Str(head.commit_cid.clone()),
                ),
                ("repoRev".to_owned(), JsonValue::Str(head.revision.clone())),
                (
                    "repoBlocks".to_owned(),
                    JsonValue::Int((repo_blocks).into()),
                ),
                (
                    "indexedRecords".to_owned(),
                    JsonValue::Int((indexed_records).into()),
                ),
                (
                    "privateStateValues".to_owned(),
                    JsonValue::Int((private_state_values).into()),
                ),
                (
                    "expectedBlobs".to_owned(),
                    JsonValue::Int((expected_blob_cids.len()).into()),
                ),
                (
                    "importedBlobs".to_owned(),
                    JsonValue::Int((imported_blobs).into()),
                ),
            ]))
        }
        AccountLifecycleCommand::RequestDelete => {
            let account = core
                .load_account(did.as_str())?
                .ok_or(PdsContextError::NotFound)?;
            let email = account
                .email
                .as_deref()
                .filter(|email| !email.is_empty())
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "account deletion requires a delivery email",
                    ))
                })?;
            let delivery = core.email_token_delivery.clone().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "dispatch_account_lifecycle",
                    "account deletion token delivery is absent",
                ))
            })?;
            let request_revision =
                core.store
                    .read(|view| {
                        view.get_kv(
                            crate::storage_ports::TABLE_ACCOUNT_DELETION_TOKENS,
                            did.as_str(),
                        )?
                        .map(|bytes| {
                            serde_json::from_slice::<crate::account::EmailTokenRecord>(&bytes)
                                .map_err(|err| {
                                    crate::persistent_state::PersistenceFailure::decode_with_source(
                                        "decode account deletion token",
                                        did.as_str(),
                                        err,
                                    )
                                })
                        })
                        .transpose()
                    })
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "repository state lock failed",
                            )
                            .with_source(error),
                        )
                    })?
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "deletion token reading failed",
                            )
                            .with_source(error),
                        )
                    })?
                    .map_or(1, |record| record.request_revision.saturating_add(1));
            let issued_at = crate::api::pds_current_timestamp().map_err(|err| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "system clock before Unix epoch",
                    )
                    .with_source(err),
                )
            })?;
            let expires_at = issued_at.checked_add(900).ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "dispatch_account_lifecycle",
                    "deletion token expiry overflow",
                ))
            })?;
            let token = core
                .token_issuer
                .issue_account_delete(did.as_str(), issued_at, request_revision)
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "deletion token issuance failed",
                        )
                        .with_source(error),
                    )
                })?;
            let token_identity = crate::core::session_store_key(&token)
                .map_err(crate::content_hash::internal("token digest failed"))?;
            let record = crate::account::EmailTokenRecord {
                consumed: false,
                did: did.as_str().to_owned(),
                token_identity,
                issued_at,
                expires_at,
                request_revision,
            };
            record.validate().map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("dispatch_account_lifecycle", "deletion token is invalid")
                        .with_source(cause),
                )
            })?;
            core.store
                .transact(
                    crate::write_transaction::Operation::AccountDeletionToken,
                    crate::write_transaction::TransactionTarget::Account(did.clone()),
                    |view| {
                        crate::write_transaction::session::decide_account_deletion_token(
                            view,
                            did.as_str(),
                            &record,
                        )
                    },
                )
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "deletion token persistence failed",
                        )
                        .with_source(error),
                    )
                })?;
            delivery
                .deliver(
                    crate::account::EmailTokenPurpose::AccountDeletion,
                    &did,
                    email,
                    &token,
                    expires_at,
                )
                .map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new(
                            "dispatch_account_lifecycle",
                            "deletion token delivery failed",
                        )
                        .with_source(cause),
                    )
                })?;
            Ok(JsonValue::Obj(vec![]))
        }
        AccountLifecycleCommand::Delete {
            did: body_did,
            password,
            token,
        } => {
            if body_did != did {
                return Err(PdsContextError::Forbidden);
            }
            let account = core
                .load_account(did.as_str())?
                .ok_or(PdsContextError::NotFound)?;
            if !neco_argon2::argon2id_verify(&account.password_hash, password.as_bytes()) {
                return Err(PdsContextError::Unauthorized);
            }
            if token == actor.token {
                return Err(PdsContextError::Unauthorized);
            }
            let deletion_token_identity = crate::core::session_store_key(&token)
                .map_err(crate::content_hash::internal("token digest failed"))?;
            let deletion_record =
                core.store
                    .read(|view| {
                        view.get_kv(
                            crate::storage_ports::TABLE_ACCOUNT_DELETION_TOKENS,
                            did.as_str(),
                        )?
                        .map(|bytes| {
                            serde_json::from_slice::<crate::account::EmailTokenRecord>(&bytes)
                                .map_err(|err| {
                                    crate::persistent_state::PersistenceFailure::decode_with_source(
                                        "decode account deletion token",
                                        did.as_str(),
                                        err,
                                    )
                                })
                        })
                        .transpose()
                    })
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "repository state lock failed",
                            )
                            .with_source(error),
                        )
                    })?
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "dispatch_account_lifecycle",
                                "deletion token reading failed",
                            )
                            .with_source(error),
                        )
                    })?
                    .ok_or(PdsContextError::Unauthorized)?;
            let now = crate::api::pds_current_timestamp().map_err(|err| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "dispatch_account_lifecycle",
                        "system clock before Unix epoch",
                    )
                    .with_source(err),
                )
            })?;
            if deletion_record.consumed
                || deletion_record.token_identity != deletion_token_identity
                || now >= deletion_record.expires_at
            {
                return Err(PdsContextError::Unauthorized);
            }
            let observed_at = rfc3339_now().map_err(PdsContextError::Internal)?;
            let owner = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
            crate::account::transition_persistent_account(
                core,
                &did,
                crate::account_lifecycle::AccountAction::Delete,
                &owner,
                Some(deletion_token_identity),
                &observed_at,
            )?;
            Ok(JsonValue::Obj(vec![]))
        }
        AccountLifecycleCommand::Activate => {
            let observed_at = rfc3339_now().map_err(PdsContextError::Internal)?;
            let owner = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
            crate::account::transition_persistent_account(
                core,
                &did,
                crate::account_lifecycle::AccountAction::ClearDeactivation,
                &owner,
                None,
                &observed_at,
            )?;
            Ok(JsonValue::Obj(vec![]))
        }
        AccountLifecycleCommand::Deactivate { delete_after } => {
            let observed_at = rfc3339_now().map_err(PdsContextError::Internal)?;
            let owner = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
            crate::account::transition_persistent_account(
                core,
                &did,
                crate::account_lifecycle::AccountAction::Deactivate { delete_after },
                &owner,
                None,
                &observed_at,
            )?;
            Ok(JsonValue::Obj(vec![]))
        }
    }
}

fn collect_standard_blob_cids(value: &JsonValue, output: &mut std::collections::BTreeSet<String>) {
    match value {
        JsonValue::Obj(entries) => {
            if value.get("$type").and_then(JsonValue::as_str) == Some("blob") {
                if let Some(cid) = value
                    .get("ref")
                    .and_then(|reference| reference.get("$link"))
                    .and_then(JsonValue::as_str)
                    .filter(|cid| neco_atproto_core::Cid::new(*cid).is_ok())
                {
                    output.insert(cid.to_owned());
                }
            }
            for (_, nested) in entries {
                collect_standard_blob_cids(nested, output);
            }
        }
        JsonValue::Arr(values) => {
            for nested in values {
                collect_standard_blob_cids(nested, output);
            }
        }
        _ => {}
    }
}

pub(crate) fn rfc3339_at(now: std::time::SystemTime) -> Result<String, ServerFailure> {
    let seconds = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|source| {
            ServerFailure::new("rfc3339_at", "rfc3339 timestamp").with_source(source)
        })?
        .as_secs();
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3_600,
        day_seconds % 3_600 / 60,
        day_seconds % 60
    ))
}

pub(crate) fn rfc3339_now() -> Result<String, ServerFailure> {
    rfc3339_at(std::time::SystemTime::now())
}

fn civil_from_days(days_since_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month, day)
}

fn contract_error(
    port: &str,
    error: crate::contracts::ContractValueFailure,
    output: bool,
) -> XrpcErrorResponse {
    let message = format!("{port} {error}");
    XrpcErrorResponse::new(
        if output { 500 } else { 400 },
        Some(if output { "Internal" } else { "InvalidRequest" }.to_owned()),
        Some(message),
    )
    .with_source(error)
}

fn insert_field(object: &mut JsonValue, name: &str, value: JsonValue) {
    if let JsonValue::Obj(fields) = object {
        if let Some((_, current)) = fields.iter_mut().find(|(field, _)| field == name) {
            *current = value;
        } else {
            fields.push((name.to_owned(), value));
        }
    }
}

fn merge_objects(left: JsonValue, right: JsonValue) -> JsonValue {
    let mut fields = left.as_object().map(<[_]>::to_vec).unwrap_or_default();
    if let Some(additions) = right.as_object() {
        for (name, value) in additions {
            if let Some((_, current)) = fields.iter_mut().find(|(field, _)| field == name) {
                *current = value.clone();
            } else {
                fields.push((name.clone(), value.clone()));
            }
        }
    }
    JsonValue::Obj(fields)
}

fn decode_binary_field(value: &JsonValue, field: &str) -> Result<Vec<u8>, ServerFailure> {
    let encoded = match value.get(field) {
        Some(JsonValue::Obj(members)) => match members.as_slice() {
            [(key, JsonValue::Str(encoded))] if key == "$bytes" => encoded,
            _ => {
                return Err(ServerFailure::new("binary_response", "invalid $bytes")
                    .with_operand_path([field, "$bytes"]))
            }
        },
        _ => {
            return Err(ServerFailure::new("binary_response", "invalid $bytes")
                .with_operand_path([field, "$bytes"]))
        }
    };
    let policy = neco_atproto_server_core::dag_cbor::atproto_bytes_policy();
    necoherence::semantic_codegen_runtime::base64_decode(&policy, encoded).map_err(|cause| {
        ServerFailure::new("binary_response", "invalid $bytes")
            .with_operand_path([field, "$bytes"])
            .with_source(cause)
    })
}

fn binary_response(value: JsonValue, field: &str, content_type: &'static str) -> Response {
    match decode_binary_field(&value, field) {
        Ok(bytes) => (
            [(
                neco_atproto_server_core::http_host::http::header::CONTENT_TYPE,
                content_type,
            )],
            bytes,
        )
            .into_response(),
        Err(failure) => xrpc_error_response(
            XrpcErrorResponse::new(
                500,
                Some("InternalServerError".to_owned()),
                Some("binary operation did not return bytes".to_owned()),
            )
            .with_source(failure),
        ),
    }
}

fn operation_response(
    route: XrpcRouteSpec,
    contracts: &crate::contracts::PdsContracts,
    value: JsonValue,
) -> Response {
    if let Some(error) = xrpc_error_from_json(&value) {
        return xrpc_error_response(error);
    }
    let raw = match route.nsid {
        "com.atproto.sync.getBlob" => Some(("blob", "application/octet-stream")),
        "com.atproto.sync.getRepo" | "com.atproto.sync.getRecord" => {
            Some(("car", "application/vnd.ipld.car"))
        }
        _ => None,
    };
    if let Some((field, mime)) = raw {
        return match contracts.validate_raw(route.nsid, "output", mime) {
            Ok(()) => binary_response(value, field, mime),
            Err(error) => xrpc_error_response(contract_error("output", error, true)),
        };
    }
    let value = public_json(value);
    let value = if contracts.output_is_absent(route.nsid)
        && matches!(&value, JsonValue::Obj(fields) if fields.is_empty())
    {
        JsonValue::Null
    } else {
        value
    };
    if let Err(error) = contracts.validate_port(route.nsid, "output", &value) {
        return xrpc_error_response(contract_error("output", error, true));
    }
    if contracts.output_is_absent(route.nsid) {
        ([], Vec::<u8>::new()).into_response()
    } else {
        json_response(value)
    }
}

fn json_response(value: JsonValue) -> Response {
    if let Some(error) = xrpc_error_from_json(&value) {
        return xrpc_error_response(error);
    }
    let value = public_json(value);
    let bytes = match necoherence::semantic_codegen_runtime::encode_json(&value) {
        Ok(text) => text.into_bytes(),
        Err(error) => {
            return xrpc_error_response(contract_error(
                "output",
                crate::contracts::ContractValueFailure::Number(error),
                true,
            ))
        }
    };
    (
        [(
            neco_atproto_server_core::http_host::http::header::CONTENT_TYPE,
            "application/json",
        )],
        bytes,
    )
        .into_response()
}

fn public_json(value: JsonValue) -> JsonValue {
    match &value {
        JsonValue::Obj(entries) => JsonValue::Obj(
            entries
                .iter()
                .filter(|(key, _)| !key.contains('-') && !key.contains('_'))
                .cloned()
                .collect(),
        ),
        _ => value,
    }
}

fn operation_error_response(error: OperationError) -> XrpcErrorResponse {
    use neco_atproto_server_core::context::PdsContextError;
    let (status, name) = match &error.0 {
        PdsContextError::InvalidRequest(_) => (400, "InvalidRequest"),
        PdsContextError::InvalidInviteCode(_) => (400, "InvalidInviteCode"),
        PdsContextError::NotFound => (404, "NotFound"),
        PdsContextError::Forbidden | PdsContextError::ForbiddenWithSource(_) => (403, "Forbidden"),
        PdsContextError::Unauthorized | PdsContextError::UnauthorizedWithSource(_) => {
            (401, "AuthenticationRequired")
        }
        PdsContextError::Unavailable(_) => (503, "ServiceUnavailable"),
        PdsContextError::Internal(_) => (500, "InternalServerError"),
    };
    let message = error.to_string();
    XrpcErrorResponse::new(status, Some(name.to_owned()), Some(message)).with_source(error)
}

fn identity_operation_error_response(error: OperationError) -> XrpcErrorResponse {
    use neco_atproto_server_core::context::PdsContextError;
    let condition = match &error.0 {
        PdsContextError::InvalidRequest(failure)
        | PdsContextError::Unavailable(failure)
        | PdsContextError::Internal(failure) => Some(failure.condition()),
        _ => None,
    };
    let mut response = operation_error_response(error);
    if let Some(condition) = condition {
        response.message = Some(condition.to_owned());
    }
    response
}

fn xrpc_error_from_json(value: &JsonValue) -> Option<XrpcErrorResponse> {
    let error = value.get("error")?.as_str()?.to_owned();
    let message = value
        .get("message")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    Some(XrpcErrorResponse::new(400, Some(error), message))
}

pub(crate) fn parse_json_body(body: &[u8]) -> Result<JsonValue, XrpcErrorResponse> {
    if body.is_empty() {
        return Ok(JsonValue::Obj(vec![]));
    }
    crate::contracts::parse_exact_json_bytes(body).map_err(|err| {
        XrpcErrorResponse::new(
            400,
            Some("InvalidRequest".into()),
            Some("invalid JSON body".into()),
        )
        .with_source(err)
    })
}

pub(crate) fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        if parts.next()? == key {
            return Some(percent_decode(parts.next().unwrap_or("")));
        }
    }
    None
}

pub(crate) fn percent_decode(value: &str) -> String {
    let mut output = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            if let (Some(high), Some(low)) = (
                bytes.get(index + 1).copied().and_then(hex_value),
                bytes.get(index + 2).copied().and_then(hex_value),
            ) {
                output.push((high << 4) | low);
                index += 3;
                continue;
            }
        } else if byte == b'+' {
            output.push(b' ');
            index += 1;
            continue;
        }
        output.push(byte);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn parse_host_handle(host: &str) -> Option<String> {
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() || host == "localhost" || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(host.to_owned())
}

fn bearer_token(headers: &neco_atproto_server_core::http_host::http::HeaderMap) -> Option<String> {
    headers
        .get(neco_atproto_server_core::http_host::http::header::AUTHORIZATION)?
        .strip_prefix("Bearer ")
        .map(str::to_owned)
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    use neco_atproto_server_core::context::PdsContextError;

    #[test]
    fn operation_status_follows_failure_variant() {
        let failures = [
            (
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "operation_status_follows_failure_variant",
                    "storage failed",
                )),
                400,
                "InvalidRequest",
            ),
            (
                PdsContextError::InvalidInviteCode(
                    neco_atproto_server_core::context::InviteCodeRejection::NotFound {
                        code: "missing-code".to_owned(),
                    },
                ),
                400,
                "InvalidInviteCode",
            ),
            (PdsContextError::NotFound, 404, "NotFound"),
            (PdsContextError::Forbidden, 403, "Forbidden"),
            (PdsContextError::Unauthorized, 401, "AuthenticationRequired"),
            (
                PdsContextError::Unavailable(ServerFailure::new(
                    "operation_status_follows_failure_variant",
                    "invalid credentials",
                )),
                503,
                "ServiceUnavailable",
            ),
            (
                PdsContextError::Internal(ServerFailure::new(
                    "operation_status_follows_failure_variant",
                    "not found",
                )),
                500,
                "InternalServerError",
            ),
        ];
        for (failure, status, name) in failures {
            let response = operation_error_response(OperationError(failure));
            assert_eq!(response.status, status);
            assert_eq!(response.error.as_deref(), Some(name));
        }
    }

    #[test]
    fn identity_messages_select_conditions_while_failures_retain_sources() {
        for (constructor, status, name) in [
            (
                PdsContextError::InvalidRequest as fn(ServerFailure) -> PdsContextError,
                400,
                "InvalidRequest",
            ),
            (PdsContextError::Unavailable, 503, "ServiceUnavailable"),
            (PdsContextError::Internal, 500, "InternalServerError"),
        ] {
            let cause = neco_atproto_identity::failure::IdentityFailure::new(
                neco_atproto_identity::failure::IdentityFailureKind::Plc,
                "validate_plc_schema",
                "test operation",
                "rotationKeys",
                "invalid key",
            );
            let error = constructor(
                ServerFailure::new(
                    "identity_messages_select_conditions_while_failures_retain_sources",
                    "Invalid operation",
                )
                .with_source(cause),
            );
            let source = std::error::Error::source(&error).unwrap();
            assert!(std::error::Error::source(source)
                .unwrap()
                .downcast_ref::<neco_atproto_identity::failure::IdentityFailure>()
                .is_some());
            let response = identity_operation_error_response(OperationError(error));
            assert_eq!(response.status, status);
            assert_eq!(response.error.as_deref(), Some(name));
            assert_eq!(response.message.as_deref(), Some("Invalid operation"));
        }
    }

    struct RejectAllValidator;

    impl TokenValidator for RejectAllValidator {
        fn validate(
            &self,
            _token: &str,
        ) -> Result<neco_atproto_xrpc::server::AuthInfo, XrpcErrorResponse> {
            Err(XrpcErrorResponse::new(
                401,
                Some("InvalidToken".to_owned()),
                Some("rejected".to_owned()),
            ))
        }
    }

    #[test]
    fn poisoned_state_mutex_returns_500_without_panicking() {
        use neco_atproto_server_core::http_host::http::{Method, StatusCode};

        let app = crate::PdsBuilder::new(neco_atproto_core::Did::new("did:web:pds.test").unwrap())
            .jwt_secret([0x44; 32])
            .build_test_fixture();
        let state = app.state.clone();
        let poisoned = state.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison mutex intentionally");
        })
        .join();
        assert!(state.lock().is_err());

        let route = crate::routes::XrpcRouteSpec {
            nsid: "com.atproto.server.describeServer",
            method: crate::routes::XrpcRouteMethod::Get,
            auth: XrpcRouteAuth::None,
        };
        let req = Request::new(Method::Get, "/xrpc/com.atproto.server.describeServer");
        let resp = dispatch_xrpc_request(route, req, state.clone(), &RejectAllValidator);
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let dpop_req = Request::new(Method::Get, "/xrpc/com.atproto.server.getSession")
            .with_header("authorization", "DPoP some-token");
        let dpop_route = crate::routes::XrpcRouteSpec {
            nsid: "com.atproto.server.getSession",
            method: crate::routes::XrpcRouteMethod::Get,
            auth: XrpcRouteAuth::Access,
        };
        let dpop_resp =
            dispatch_xrpc_request(dpop_route, dpop_req, state.clone(), &RejectAllValidator);
        assert_eq!(dpop_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let par_req = Request::new(Method::Post, "/oauth/par");
        let par_resp = crate::oauth::http::handle_par(par_req, state.clone());
        assert_eq!(par_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let admin_req = Request::new(Method::Get, "/xrpc/com.atproto.admin.getAccountInfo")
            .with_query("did=did:plc:abc");
        let admin_resp = crate::admin::handle_get_account_info(admin_req, state);
        assert_eq!(admin_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn rfc3339_now_failure_keeps_system_time_source() {
        use std::error::Error;
        let before_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        let failure = rfc3339_at(before_epoch).expect_err("clock before Unix epoch must fail");
        assert_eq!(failure.condition(), "rfc3339 timestamp");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<std::time::SystemTimeError>())
            .is_some());
    }

    #[test]
    fn binary_response_rejects_invalid_bytes_with_provenance_and_returns_500() {
        use neco_atproto_server_core::http_host::http::StatusCode;
        use necoherence::semantic_codegen_runtime::{BytesCodecCondition, BytesCodecFailure};
        use std::error::Error;

        let valid = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str("AQ==".to_owned()),
            )]),
        )]);
        assert_eq!(decode_binary_field(&valid, "blob").unwrap(), vec![0x01]);
        let ok_resp = binary_response(valid, "blob", "application/octet-stream");
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let invalid = JsonValue::Obj(vec![(
            "car".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str("-_8=".to_owned()),
            )]),
        )]);
        let failure = decode_binary_field(&invalid, "car").unwrap_err();
        assert_eq!(failure.operand_path(), ["car", "$bytes"]);
        let codec_err = failure
            .source()
            .and_then(|source| source.downcast_ref::<BytesCodecFailure>())
            .expect("BytesCodecFailure source");
        assert_eq!(
            codec_err.condition,
            BytesCodecCondition::InvalidCharacter {
                offset: 0,
                byte: b'-',
            }
        );
        let err_resp = binary_response(invalid, "car", "application/vnd.ipld.car");
        assert_eq!(err_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let multi_key = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![
                ("$bytes".to_owned(), JsonValue::Str("AQ".to_owned())),
                ("x".to_owned(), JsonValue::Int(1.into())),
            ]),
        )]);
        assert!(decode_binary_field(&multi_key, "blob").is_err());
        let multi_resp = binary_response(multi_key, "blob", "application/octet-stream");
        assert_eq!(multi_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
