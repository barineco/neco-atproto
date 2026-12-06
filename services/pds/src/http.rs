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

fn method_as_str(method: &neco_atproto_server_core::http_host::http::Method) -> &str {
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
        Some(header[5..].trim())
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

pub(crate) fn dispatch_xrpc_request(
    route: XrpcRouteSpec,
    request: Request,
    state: SharedState,
    validator: &dyn TokenValidator,
) -> Response {
    let dpop_token = dpop_authorization_token(request.headers()).map(str::to_owned);
    let dpop_proof = dpop_proof_header(request.headers()).map(str::to_owned);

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
            return xrpc_error_response(XrpcErrorResponse {
                status: 500,
                error: Some("InternalServerError".to_owned()),
                message: Some("PDS state lock is poisoned".to_owned()),
            });
        }
    };

    if let Some(access_token) = dpop_token {
        let store = match core.metadata_store() {
            Ok(store) => store,
            Err(err) => {
                return crate::oauth::http::oauth_error_response(
                    &crate::oauth::OAuthAsError::new(
                        500,
                        "server_error",
                        "dispatch_xrpc_request",
                        "metadata store access failed",
                    )
                    .with_source(err),
                );
            }
        };
        let pds_endpoint = core.pds_endpoint.clone();
        let now = crate::api::pds_current_timestamp();
        match route.auth {
            XrpcRouteAuth::Refresh => {
                let err = match crate::oauth::dpop::issue_dpop_nonce(
                    store.as_ref(),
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
                    store.as_ref(),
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
                if let Ok(nonce) = crate::oauth::dpop::issue_dpop_nonce(
                    store.as_ref(),
                    crate::oauth::dpop::DpopNonceNamespace::ResourceServer,
                    now,
                ) {
                    return crate::oauth::http::attach_header(response, "dpop-nonce", &nonce);
                }
                return response;
            }
        }
    }

    let response = dispatch_xrpc_request_inner(route, request, &mut core, validator, None);
    if dpop_proof.is_some() {
        if let Ok(store) = core.metadata_store() {
            if let Ok(nonce) = crate::oauth::dpop::issue_dpop_nonce(
                store.as_ref(),
                crate::oauth::dpop::DpopNonceNamespace::ResourceServer,
                crate::api::pds_current_timestamp(),
            ) {
                return crate::oauth::http::attach_header(response, "dpop-nonce", &nonce);
            }
        }
    }
    response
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
            return xrpc_error_response(XrpcErrorResponse {
                status: 400,
                error: Some("InvalidRequest".to_owned()),
                message: Some(
                    "input $: bounded application/vnd.ipld.car Content-Length is required"
                        .to_owned(),
                ),
            });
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
                JsonValue::Str(neco_base64::encode_url(
                    binary_body.as_deref().unwrap_or_default(),
                )),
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

    if route.auth != XrpcRouteAuth::None {
        let (auth_did, auth_token) = if let Some((did, token)) = dpop_actor {
            (did, Some(token))
        } else {
            let auth = match authorize_bearer_header(
                validator,
                headers.get(neco_atproto_server_core::http_host::http::header::AUTHORIZATION),
            ) {
                Ok(auth) => auth,
                Err(error) => return xrpc_error_response(error),
            };
            let accepted = matches!(
                (route.auth, auth.scope),
                (XrpcRouteAuth::Access, AuthScope::Full)
                    | (XrpcRouteAuth::Refresh, AuthScope::Transitional)
            );
            if !accepted {
                return xrpc_error_response(XrpcErrorResponse {
                    status: 401,
                    error: Some("InvalidToken".to_owned()),
                    message: Some("token scope does not match the route".to_owned()),
                });
            }
            (auth.did, bearer_token(&headers))
        };
        bearer_did = Some(auth_did.clone());
        authenticated_token = auth_token.clone();
        if let Some(token) = auth_token {
            if is_account_lifecycle(route.nsid) {
                let did = match neco_atproto_core::Did::new(&auth_did) {
                    Ok(did) => did,
                    Err(_) => {
                        return xrpc_error_response(XrpcErrorResponse {
                            status: 401,
                            error: Some("InvalidToken".to_owned()),
                            message: Some("token DID is invalid".to_owned()),
                        })
                    }
                };
                let capability_identity = match crate::content_hash::sha256_hex(token.as_bytes()) {
                    Ok(identity) => identity,
                    Err(error) => {
                        return xrpc_error_response(operation_error_response(OperationError(
                            crate::content_hash::internal("token digest failed")(error),
                        )))
                    }
                };
                lifecycle_actor = Some(VerifiedAccountActor {
                    did,
                    capability_identity,
                    token: token.clone(),
                });
            } else {
                insert_field(&mut input, "did", JsonValue::Str(auth_did));
            }
            let name = match route.auth {
                XrpcRouteAuth::Access => "access-jwt",
                XrpcRouteAuth::Refresh => "refresh-jwt",
                XrpcRouteAuth::None => unreachable!(),
            };
            if !is_account_lifecycle(route.nsid) {
                insert_field(&mut input, name, JsonValue::Str(token));
            }
        }
    }

    if route.nsid == "com.atproto.server.getSession" && is_dpop_actor {
        let Some(did) = bearer_did.clone() else {
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("session DID is absent".to_owned()),
            });
        };
        return match core.get_session_account_json(&JsonValue::Obj(vec![(
            "did".to_owned(),
            JsonValue::Str(did),
        )])) {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if is_did_signing_action(route.nsid) {
        let did = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok());
        let result = match route.nsid {
            "com.atproto.server.reserveSigningKey" => {
                crate::hosting_routes::reserve_signing_key(core, &input)
            }
            "com.atproto.identity.getRecommendedDidCredentials" => match did {
                Some(did) => crate::hosting_routes::get_recommended_did_credentials(core, &did),
                None => Err(did_action_did_absent()),
            },
            "com.atproto.identity.requestPlcOperationSignature" => match did {
                Some(did) => crate::hosting_routes::request_plc_operation_signature(core, &did),
                None => Err(did_action_did_absent()),
            },
            "com.atproto.identity.signPlcOperation" => match did {
                Some(did) => crate::hosting_routes::sign_plc_operation(core, &did, &input),
                None => Err(did_action_did_absent()),
            },
            "com.atproto.identity.submitPlcOperation" => match did {
                Some(did) => crate::hosting_routes::submit_plc_operation(core, &did, &input),
                None => Err(did_action_did_absent()),
            },
            _ => unreachable!("did signing action was selected above"),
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
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("repository DID is absent".to_owned()),
            });
        };
        let Some(import_stream) = repository_import.as_mut() else {
            return xrpc_error_response(XrpcErrorResponse {
                status: 400,
                error: Some("InvalidRequest".to_owned()),
                message: Some(
                    "input $: bounded application/vnd.ipld.car Content-Length is required"
                        .to_owned(),
                ),
            });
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
                    ServerFailure::new("inactive repository import failed").with_source(error),
                ),
            ))),
        };
    }
    if route.nsid == "com.atproto.repo.listMissingBlobs" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("repository DID is absent".to_owned()),
            });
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
                            ServerFailure::new("missing blob limit is invalid"),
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
                            ServerFailure::new("missing blob cursor is invalid"),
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
                    InactiveImportFailure::CursorInvalid => (
                        true,
                        "missing blob cursor is invalid",
                        cursor.map(str::to_owned),
                    ),
                    _ => (false, "missing blob listing failed", None),
                };
                let mut failure = ServerFailure::new(condition);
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
                            ("size".to_owned(), JsonValue::Num((bytes.len()).into())),
                        ]),
                    )]),
                ),
                Err(error) => xrpc_error_response(operation_error_response(OperationError(
                    neco_atproto_server_core::context::PdsContextError::Internal(
                        ServerFailure::new("inactive blob upload failed").with_source(error),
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
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("account DID is absent".to_owned()),
            });
        };
        return match core.preferences.get(&did) {
            Ok(value) => operation_response(route, &contracts, value),
            Err(error) => xrpc_error_response(operation_error_response(OperationError(error))),
        };
    }
    if route.nsid == "app.bsky.actor.putPreferences" {
        let Some(did) = bearer_did
            .as_deref()
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
        else {
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("account DID is absent".to_owned()),
            });
        };
        let Some(preferences) = input
            .get("preferences")
            .filter(|value| value.as_array().is_some())
            .cloned()
        else {
            return xrpc_error_response(operation_error_response(OperationError(
                neco_atproto_server_core::context::PdsContextError::InvalidRequest(
                    ServerFailure::new("preferences are absent"),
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
                                ServerFailure::new("token digest failed").with_source(error),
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
                if core
                    .authorize_repository_write(&bearer, &repository, &actor_capability_identity)
                    .is_err()
                {
                    return xrpc_error_response(XrpcErrorResponse {
                        status: 403,
                        error: Some("Forbidden".to_owned()),
                        message: Some(
                            "repository authority verification rejected the write".to_owned(),
                        ),
                    });
                }
            }
            _ => {
                return xrpc_error_response(XrpcErrorResponse {
                    status: 400,
                    error: Some("InvalidRequest".to_owned()),
                    message: Some("repository DID is required".to_owned()),
                });
            }
        }
    }
    let public_sync = if matches!(
        route.nsid,
        "com.atproto.sync.getRepo"
            | "com.atproto.sync.getBlob"
            | "com.atproto.sync.getRecord"
            | "com.atproto.repo.getRecord"
    ) {
        let field = match route.nsid {
            "com.atproto.repo.getRecord" => "repo",
            "com.atproto.sync.getRepo"
            | "com.atproto.sync.getBlob"
            | "com.atproto.sync.getRecord" => "did",
            _ => unreachable!("public sync route was selected above"),
        };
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
                return xrpc_error_response(XrpcErrorResponse {
                    status: 400,
                    error: Some("InvalidRequest".to_owned()),
                    message: Some("public repository DID is required".to_owned()),
                })
            }
        };
        let grant = match crate::account::authorize_persistent_public_sync(core, &subject) {
            Ok(grant) => grant,
            Err(_) => {
                return xrpc_error_response(XrpcErrorResponse {
                    status: 403,
                    error: Some("Forbidden".to_owned()),
                    message: Some("public synchronization is unavailable".to_owned()),
                })
            }
        };
        Some((subject, grant))
    } else {
        None
    };
    if is_account_lifecycle(route.nsid) {
        let Some(actor) = lifecycle_actor else {
            return xrpc_error_response(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("verified account actor is absent".to_owned()),
            });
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
        if crate::account::consume_persistent_public_sync(core, subject, grant).is_err() {
            return xrpc_error_response(XrpcErrorResponse {
                status: 403,
                error: Some("Forbidden".to_owned()),
                message: Some("public synchronization grant is stale".to_owned()),
            });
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

fn is_did_signing_action(nsid: &str) -> bool {
    matches!(
        nsid,
        "com.atproto.server.reserveSigningKey"
            | "com.atproto.identity.getRecommendedDidCredentials"
            | "com.atproto.identity.requestPlcOperationSignature"
            | "com.atproto.identity.signPlcOperation"
            | "com.atproto.identity.submitPlcOperation"
    )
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
    capability_identity: String,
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
                            ServerFailure::new("required lifecycle string is absent")
                                .with_subject(name),
                        )
                    })
            };
            let did = neco_atproto_core::Did::new(string("did")?).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid did")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })?;
            let password = string("password")?;
            let token = string("token")?;
            if password.is_empty() || token.is_empty() {
                return Err(PdsContextError::InvalidRequest(ServerFailure::new(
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
    use crate::account::AccountTransitionAction;
    use neco_atproto_server_core::context::PdsContextError;

    let command = decode_account_lifecycle(nsid, input)?;
    let did = actor.did.clone();
    if matches!(command, AccountLifecycleCommand::Check) {
        let account_bytes = core
            .store
            .get_account_by_did(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account loading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::NotFound)?;
        let value: serde_json::Value = serde_json::from_slice(&account_bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account JSON decoding failed").with_source(error),
            )
        })?;
        let availability: crate::account::AccountAvailability =
            serde_json::from_value(value.get("availability").cloned().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("availability is absent"))
            })?)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account availability decoding failed").with_source(error),
                )
            })?;
        let persistent = core.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        let head = persistent
            .get_repo_head(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("repository head reading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::NotFound)?;
        let commit_cid = neco_atproto_core::Cid::new(&head.commit_cid).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository head commit CID is invalid").with_source(error),
            )
        })?;
        let commit_bytes =
            neco_atproto_repo::blockstore::BlockStore::read_block(persistent.blocks(), &commit_cid)
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("repository commit reading failed").with_source(error),
                    )
                })?
                .ok_or(PdsContextError::NotFound)?;
        let commit = neco_atproto_repo::CommitData::decode(&commit_bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository commit decoding failed").with_source(error),
            )
        })?;
        let entries = neco_atproto_repo::mst::MstWalker::new(
            persistent.blocks(),
            &neco_atproto_repo::DagCborMstDecoder,
        )
        .list_by_prefix(commit.data(), "", None, None)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository MST walk failed").with_source(error),
            )
        })?;
        let indexed_records = entries.len();
        let mut expected_blob_cids = std::collections::BTreeSet::new();
        for (_, record_cid) in &entries {
            if let Ok(Some(record_bytes)) = neco_atproto_repo::blockstore::BlockStore::read_block(
                persistent.blocks(),
                record_cid,
            ) {
                if let Ok(record_value) =
                    neco_atproto_server_core::dag_cbor::decode_record(&record_bytes)
                {
                    collect_standard_blob_cids(&record_value, &mut expected_blob_cids);
                }
            }
        }
        let mut imported_blobs = 0usize;
        for cid in &expected_blob_cids {
            if persistent.has_blob(cid).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("blob existence check failed").with_source(error),
                )
            })? {
                imported_blobs += 1;
            }
        }
        let private_state_values = persistent
            .session_hashes_for_did(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("session count lookup failed").with_source(error),
                )
            })?
            .len();
        let valid_did = neco_atproto_core::Did::new(did.as_str()).is_ok()
            && persistent
                .get_did_document_receipt(did.as_str())
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("DID receipt lookup failed").with_source(error),
                    )
                })?
                .is_some();
        let repo_blocks = crate::persistent_state::count_reachable_blocks(
            persistent.blocks(),
            &commit_cid,
            commit.data(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository block count failed").with_source(error),
            )
        })?;
        return Ok(JsonValue::Obj(vec![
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
                JsonValue::Num((repo_blocks).into()),
            ),
            (
                "indexedRecords".to_owned(),
                JsonValue::Num((indexed_records).into()),
            ),
            (
                "privateStateValues".to_owned(),
                JsonValue::Num((private_state_values).into()),
            ),
            (
                "expectedBlobs".to_owned(),
                JsonValue::Num((expected_blob_cids.len()).into()),
            ),
            (
                "importedBlobs".to_owned(),
                JsonValue::Num((imported_blobs).into()),
            ),
        ]));
    }
    if matches!(command, AccountLifecycleCommand::RequestDelete) {
        let account_bytes = core
            .store
            .get_account_by_did(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account loading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::NotFound)?;
        let account: serde_json::Value =
            serde_json::from_slice(&account_bytes).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account JSON decoding failed").with_source(error),
                )
            })?;
        let email = account
            .get("email")
            .and_then(serde_json::Value::as_str)
            .filter(|email| !email.is_empty())
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "account deletion requires a delivery email",
                ))
            })?;
        let delivery = core.email_token_delivery.clone().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "account deletion token delivery is absent",
            ))
        })?;
        let repository_store = core.repository_store.clone();
        let persistent = repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        let request_revision = persistent
            .get_account_deletion_token(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("deletion token reading failed").with_source(error),
                )
            })?
            .map_or(1, |record| record.request_revision.saturating_add(1));
        let issued_at = crate::api::pds_current_timestamp();
        let expires_at = issued_at.checked_add(900).ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("deletion token expiry overflow"))
        })?;
        let token = core
            .token_issuer
            .issue_account_delete(did.as_str(), issued_at, request_revision)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("deletion token issuance failed").with_source(error),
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
                ServerFailure::new("deletion token is invalid").with_source(cause),
            )
        })?;
        persistent
            .put_account_deletion_token(did.as_str(), &record)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("deletion token persistence failed").with_source(error),
                )
            })?;
        drop(persistent);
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
                    ServerFailure::new("deletion token delivery failed").with_source(cause),
                )
            })?;
        return Ok(JsonValue::Obj(vec![]));
    }
    if let AccountLifecycleCommand::Delete {
        did: body_did,
        password,
        token,
    } = &command
    {
        if body_did != &did {
            return Err(PdsContextError::Forbidden);
        }
        let account = core
            .load_account(did.as_str())?
            .ok_or(PdsContextError::NotFound)?;
        if !neco_argon2::argon2id_verify(&account.password_hash, password.as_bytes()) {
            return Err(PdsContextError::Unauthorized);
        }
        if token == &actor.token {
            return Err(PdsContextError::Unauthorized);
        }
        let deletion_token_identity = crate::core::session_store_key(token)
            .map_err(crate::content_hash::internal("token digest failed"))?;
        let persistent = core.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        let deletion_record = persistent
            .get_account_deletion_token(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("deletion token reading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::Unauthorized)?;
        if deletion_record.consumed
            || deletion_record.token_identity != deletion_token_identity
            || crate::api::pds_current_timestamp() >= deletion_record.expires_at
        {
            return Err(PdsContextError::Unauthorized);
        }
        drop(persistent);
        crate::account::transition_persistent_account(
            core,
            &did,
            AccountTransitionAction::Delete {
                deletion_token_identity,
            },
            &actor.capability_identity,
            &rfc3339_now(),
        )?;
        return Ok(JsonValue::Obj(vec![]));
    }
    if matches!(command, AccountLifecycleCommand::Activate) {
        let account_bytes = core
            .store
            .get_account_by_did(did.as_str())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account loading failed").with_source(error),
                )
            })?
            .ok_or(PdsContextError::NotFound)?;
        let value: serde_json::Value = serde_json::from_slice(&account_bytes).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account JSON decoding failed").with_source(error),
            )
        })?;
        let availability: crate::account::AccountAvailability =
            serde_json::from_value(value.get("availability").cloned().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("availability is absent"))
            })?)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account availability decoding failed").with_source(error),
                )
            })?;
        if availability.policy() != crate::account::AccountStatusPolicy::RepositoryRepair {
            return Err(PdsContextError::Forbidden);
        }
        use crate::account::AccountLifecycleAdministrationPort;
        crate::account::account_lifecycle_administration(core).activate(
            &did,
            &actor.capability_identity,
            &rfc3339_now(),
        )?;
        return Ok(JsonValue::Obj(vec![]));
    }
    let action = match command {
        AccountLifecycleCommand::Activate => unreachable!("activation returned above"),
        AccountLifecycleCommand::Deactivate { delete_after } => {
            AccountTransitionAction::Deactivate { delete_after }
        }
        AccountLifecycleCommand::Delete { .. }
        | AccountLifecycleCommand::Check
        | AccountLifecycleCommand::RequestDelete => {
            return Err(PdsContextError::InvalidRequest(ServerFailure::new(
                "lifecycle command has no state transition",
            )));
        }
    };
    crate::account::transition_persistent_account(
        core,
        &did,
        action,
        &actor.capability_identity,
        &rfc3339_now(),
    )?;
    Ok(JsonValue::Obj(vec![]))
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

pub(crate) fn rfc3339_now() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let days = (seconds / 86_400) as i64;
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        day_seconds / 3_600,
        day_seconds % 3_600 / 60,
        day_seconds % 60
    )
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
    XrpcErrorResponse {
        status: if output { 500 } else { 400 },
        error: Some(if output { "Internal" } else { "InvalidRequest" }.to_owned()),
        message: Some(format!("{port} {error}")),
    }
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

fn binary_response(value: JsonValue, field: &str, content_type: &'static str) -> Response {
    let bytes = value
        .get(field)
        .and_then(|value| value.get("$bytes"))
        .and_then(JsonValue::as_str)
        .and_then(|encoded| neco_base64::decode_url(encoded).ok());
    match bytes {
        Some(bytes) => (
            [(
                neco_atproto_server_core::http_host::http::header::CONTENT_TYPE,
                content_type,
            )],
            bytes,
        )
            .into_response(),
        None => xrpc_error_response(XrpcErrorResponse {
            status: 500,
            error: Some("InternalServerError".to_owned()),
            message: Some("binary operation did not return bytes".to_owned()),
        }),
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
                crate::contracts::ContractValueFailure::Runtime(error),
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
        PdsContextError::Forbidden => (403, "Forbidden"),
        PdsContextError::Unauthorized => (401, "AuthenticationRequired"),
        PdsContextError::Unavailable(_) => (503, "ServiceUnavailable"),
        PdsContextError::Internal(_) => (500, "InternalServerError"),
    };
    XrpcErrorResponse {
        status,
        error: Some(name.to_owned()),
        message: Some(error.to_string()),
    }
}

fn identity_operation_error_response(error: OperationError) -> XrpcErrorResponse {
    use neco_atproto_server_core::context::PdsContextError;
    let condition = match &error.0 {
        PdsContextError::InvalidRequest(failure)
        | PdsContextError::Unavailable(failure)
        | PdsContextError::Internal(failure) => Some(failure.condition),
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
    Some(XrpcErrorResponse {
        status: 400,
        error: Some(error),
        message,
    })
}

pub(crate) fn parse_json_body(body: &[u8]) -> Result<JsonValue, XrpcErrorResponse> {
    if body.is_empty() {
        return Ok(JsonValue::Obj(vec![]));
    }
    crate::contracts::parse_exact_json_bytes(body).map_err(|_| XrpcErrorResponse {
        status: 400,
        error: Some("InvalidRequest".into()),
        message: Some("invalid JSON body".into()),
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
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                output.push(high << 4 | low);
                index += 3;
                continue;
            }
        } else if bytes[index] == b'+' {
            output.push(b' ');
            index += 1;
            continue;
        }
        output.push(bytes[index]);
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
                PdsContextError::InvalidRequest(ServerFailure::new("storage failed")),
                400,
                "InvalidRequest",
            ),
            (
                PdsContextError::InvalidInviteCode("invite code not found".to_owned()),
                400,
                "InvalidInviteCode",
            ),
            (PdsContextError::NotFound, 404, "NotFound"),
            (PdsContextError::Forbidden, 403, "Forbidden"),
            (PdsContextError::Unauthorized, 401, "AuthenticationRequired"),
            (
                PdsContextError::Unavailable(ServerFailure::new("invalid credentials")),
                503,
                "ServiceUnavailable",
            ),
            (
                PdsContextError::Internal(ServerFailure::new("not found")),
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
            let error = constructor(ServerFailure::new("Invalid operation").with_source(cause));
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
            Err(XrpcErrorResponse {
                status: 401,
                error: Some("InvalidToken".to_owned()),
                message: Some("rejected".to_owned()),
            })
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

        let admin_req = Request::new(Method::Get, crate::admin::PATH_GET_ACCOUNT_INFO)
            .with_query("did=did:plc:abc");
        let admin_resp = crate::admin::handle_get_account_info(admin_req, state);
        assert_eq!(admin_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
