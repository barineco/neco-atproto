use serde::{Deserialize, Serialize};
use url::Url;

use crate::oauth::client::{
    validate_loopback_client_id, validate_par_client_params, validate_pkce_challenge,
    verify_pkce_s256,
};
use crate::oauth::dpop::{
    issue_dpop_nonce, verify_dpop_proof, DpopNonceNamespace, DpopVerificationRequest,
};
use crate::oauth::metadata::normalize_issuer_origin;
use crate::oauth::{constant_time_eq, random_base64url_token, sha256_base64url, OAuthAsError};
use crate::storage_ports::{
    MetadataBatchOp, PdsMetadataStore, StorageError, TABLE_ACCOUNTS, TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
};

pub const PAR_TTL_SECS: u64 = 120;
pub const AUTH_CODE_TTL_SECS: u64 = 300;
pub const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredParRequest {
    pub request_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub login_hint: Option<String>,
    pub dpop_jkt: String,
    pub csrf_token: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredAuthCode {
    pub did: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub code_challenge: String,
    pub dpop_jkt: String,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredAccessToken {
    did: String,
    client_id: String,
    scope: String,
    dpop_jkt: String,
    refresh_hash: String,
    expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredRefreshToken {
    did: String,
    client_id: String,
    scope: String,
    dpop_jkt: String,
    access_hash: String,
    expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct ParInput<'a> {
    pub pds_endpoint: &'a str,
    pub dpop_header: Option<&'a str>,
    pub response_type: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub scope: &'a str,
    pub state: Option<&'a str>,
    pub code_challenge: &'a str,
    pub code_challenge_method: &'a str,
    pub login_hint: Option<&'a str>,
    pub client_assertion_type: Option<&'a str>,
    pub client_assertion: Option<&'a str>,
    pub now: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParOutput {
    pub request_uri: String,
    pub expires_in: u64,
    pub dpop_nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeView {
    pub request_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub login_hint: Option<String>,
    pub csrf_token: String,
}

#[derive(Clone, Debug)]
pub struct ExchangeCodeInput<'a> {
    pub pds_endpoint: &'a str,
    pub dpop_header: Option<&'a str>,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code: &'a str,
    pub code_verifier: &'a str,
    pub client_assertion_type: Option<&'a str>,
    pub client_assertion: Option<&'a str>,
    pub now: u64,
}

#[derive(Clone, Debug)]
pub struct RefreshTokenInput<'a> {
    pub pds_endpoint: &'a str,
    pub dpop_header: Option<&'a str>,
    pub client_id: &'a str,
    pub refresh_token: &'a str,
    pub client_assertion_type: Option<&'a str>,
    pub client_assertion: Option<&'a str>,
    pub now: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenOutput {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
    pub sub: String,
    pub iss: String,
    pub dpop_nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedDpopAccess {
    pub did: String,
    pub client_id: String,
    pub scope: String,
    pub dpop_nonce: String,
}

fn access_key(hash: &str) -> String {
    format!("access:{hash}")
}

fn refresh_key(hash: &str) -> String {
    format!("refresh:{hash}")
}

#[derive(Deserialize)]
struct DidRecord {
    did: String,
}

pub(crate) fn collect_oauth_keys_for_did(
    store: &dyn PdsMetadataStore,
    did: &str,
) -> Result<(Vec<String>, Vec<String>), StorageError> {
    let mut token_keys = Vec::new();
    for (key, bytes) in store.list_kv(TABLE_OAUTH_TOKENS)? {
        let record: DidRecord = serde_json::from_slice(&bytes).map_err(|err| {
            StorageError::new(
                "decode oauth token",
                key.clone(),
                crate::storage_ports::StorageErrorKind::Decode,
                "failed to decode OAuth token record",
            )
            .with_source(err)
        })?;
        if record.did == did {
            token_keys.push(key);
        }
    }
    token_keys.sort();
    let mut auth_code_keys = Vec::new();
    for (key, bytes) in store.list_kv(TABLE_OAUTH_AUTH_CODES)? {
        let record: DidRecord = serde_json::from_slice(&bytes).map_err(|err| {
            StorageError::new(
                "decode oauth auth code",
                key.clone(),
                crate::storage_ports::StorageErrorKind::Decode,
                "failed to decode OAuth auth code record",
            )
            .with_source(err)
        })?;
        if record.did == did {
            auth_code_keys.push(key);
        }
    }
    auth_code_keys.sort();
    Ok((token_keys, auth_code_keys))
}

fn ensure_account_available(
    store: &dyn PdsMetadataStore,
    operation: &'static str,
    did: &str,
    fresh_nonce: &str,
    unavailable_error: impl FnOnce() -> OAuthAsError,
) -> Result<(), OAuthAsError> {
    let Some(account_bytes) = store.get_kv(TABLE_ACCOUNTS, did).map_err(|err| {
        OAuthAsError::storage(operation, err).with_dpop_nonce(fresh_nonce.to_owned())
    })?
    else {
        return Err(unavailable_error().with_dpop_nonce(fresh_nonce.to_owned()));
    };
    let account = crate::core::PdsCore::decode_account_bytes(&account_bytes).map_err(|err| {
        OAuthAsError::new(500, "server_error", operation, "failed to decode account")
            .with_source(err)
            .with_dpop_nonce(fresh_nonce.to_owned())
    })?;
    if account.credentials_revoked
        || !account.availability.is_available()
        || account.availability.policy() != crate::account::AccountStatusPolicy::Normal
    {
        return Err(unavailable_error().with_dpop_nonce(fresh_nonce.to_owned()));
    }
    Ok(())
}

fn reject_private_key_jwt(
    operation: &'static str,
    client_assertion_type: Option<&str>,
    client_assertion: Option<&str>,
) -> Result<(), OAuthAsError> {
    if client_assertion_type.is_some_and(|v| !v.is_empty())
        || client_assertion.is_some_and(|v| !v.is_empty())
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_client",
            operation,
            "private_key_jwt client authentication is not supported",
        ));
    }
    Ok(())
}

pub fn create_par(
    store: &dyn PdsMetadataStore,
    input: &ParInput<'_>,
) -> Result<ParOutput, OAuthAsError> {
    let op = "create_par";
    let origin = normalize_issuer_origin(input.pds_endpoint);
    let par_url = format!("{origin}/oauth/par");

    if let Err(err) =
        reject_private_key_jwt(op, input.client_assertion_type, input.client_assertion)
    {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(err.with_dpop_nonce(nonce));
    }

    let Some(proof_jwt) = input.dpop_header.filter(|v| !v.is_empty()) else {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(
            OAuthAsError::invalid_dpop_proof(op, "DPoP header is required").with_dpop_nonce(nonce),
        );
    };

    let (verified_dpop, fresh_nonce) = verify_dpop_proof(
        store,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &par_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    )?;

    if input.response_type != "code" {
        return Err(OAuthAsError::new(
            400,
            "unsupported_response_type",
            op,
            "response_type must be code",
        )
        .with_dpop_nonce(fresh_nonce));
    }

    let validated_client =
        validate_par_client_params(op, input.client_id, input.redirect_uri, input.scope)
            .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    validate_pkce_challenge(op, input.code_challenge, input.code_challenge_method)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let request_id =
        random_base64url_token(op).map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{request_id}");
    let csrf_token =
        random_base64url_token(op).map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let stored = StoredParRequest {
        request_uri: request_uri.clone(),
        client_id: validated_client.client_id,
        redirect_uri: validated_client.redirect_uri,
        scope: validated_client.scope,
        state: input.state.filter(|v| !v.is_empty()).map(str::to_owned),
        code_challenge: input.code_challenge.to_owned(),
        login_hint: input
            .login_hint
            .filter(|v| !v.is_empty())
            .map(str::to_owned),
        dpop_jkt: verified_dpop.jkt,
        csrf_token,
        expires_at: input.now.saturating_add(PAR_TTL_SECS),
    };
    let encoded = serde_json::to_vec(&stored).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to encode PAR request")
            .with_source(err)
            .with_dpop_nonce(fresh_nonce.clone())
    })?;
    store
        .put_kv(TABLE_OAUTH_PAR_REQUESTS, &request_uri, &encoded)
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?;

    Ok(ParOutput {
        request_uri,
        expires_in: PAR_TTL_SECS,
        dpop_nonce: fresh_nonce,
    })
}

fn load_valid_par(
    store: &dyn PdsMetadataStore,
    operation: &'static str,
    client_id: &str,
    request_uri: &str,
    now: u64,
) -> Result<StoredParRequest, OAuthAsError> {
    if request_uri.is_empty() || client_id.is_empty() {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "client_id and request_uri are required",
        ));
    }
    let Some(bytes) = store
        .get_kv(TABLE_OAUTH_PAR_REQUESTS, request_uri)
        .map_err(|err| OAuthAsError::storage(operation, err))?
    else {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "request_uri is unknown or already consumed",
        ));
    };
    let stored: StoredParRequest = serde_json::from_slice(&bytes).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            operation,
            "failed to decode stored PAR request",
        )
        .with_source(err)
    })?;
    if now >= stored.expires_at {
        let _ = store.delete_kv(TABLE_OAUTH_PAR_REQUESTS, request_uri);
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "request_uri has expired",
        ));
    }
    if stored.client_id != client_id {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "client_id does not match PAR request",
        ));
    }
    Ok(stored)
}

pub fn prepare_authorize(
    store: &dyn PdsMetadataStore,
    client_id: &str,
    request_uri: &str,
    now: u64,
) -> Result<AuthorizeView, OAuthAsError> {
    let par = load_valid_par(store, "prepare_authorize", client_id, request_uri, now)?;
    Ok(AuthorizeView {
        request_uri: par.request_uri,
        client_id: par.client_id,
        redirect_uri: par.redirect_uri,
        scope: par.scope,
        login_hint: par.login_hint,
        csrf_token: par.csrf_token,
    })
}

pub fn validate_authorize_csrf(
    store: &dyn PdsMetadataStore,
    client_id: &str,
    request_uri: &str,
    csrf_token: &str,
    now: u64,
) -> Result<StoredParRequest, OAuthAsError> {
    let op = "validate_authorize_csrf";
    let par = load_valid_par(store, op, client_id, request_uri, now)?;
    if !constant_time_eq(csrf_token.as_bytes(), par.csrf_token.as_bytes()) {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "CSRF token mismatch",
        ));
    }
    Ok(par)
}

pub fn approve_authorize(
    store: &dyn PdsMetadataStore,
    pds_endpoint: &str,
    par: &StoredParRequest,
    did: &str,
    now: u64,
) -> Result<String, OAuthAsError> {
    let op = "approve_authorize";
    let code = random_base64url_token(op)?;
    let code_hash = sha256_base64url(op, code.as_bytes())?;
    let stored_code = StoredAuthCode {
        did: did.to_owned(),
        client_id: par.client_id.clone(),
        redirect_uri: par.redirect_uri.clone(),
        scope: par.scope.clone(),
        code_challenge: par.code_challenge.clone(),
        dpop_jkt: par.dpop_jkt.clone(),
        expires_at: now.saturating_add(AUTH_CODE_TTL_SECS),
    };
    let encoded_code = serde_json::to_vec(&stored_code).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            op,
            "failed to encode authorization code",
        )
        .with_source(err)
    })?;
    store
        .apply_batch(&[
            MetadataBatchOp::Delete {
                table: TABLE_OAUTH_PAR_REQUESTS,
                key: par.request_uri.clone(),
            },
            MetadataBatchOp::Put {
                table: TABLE_OAUTH_AUTH_CODES,
                key: code_hash,
                value: encoded_code,
            },
        ])
        .map_err(|err| OAuthAsError::storage(op, err))?;

    let mut redirect = Url::parse(&par.redirect_uri).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "stored redirect_uri is invalid")
            .with_source(err)
    })?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(state) = par.state.as_deref() {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", &normalize_issuer_origin(pds_endpoint));
    }
    Ok(redirect.to_string())
}

pub fn deny_authorize(
    store: &dyn PdsMetadataStore,
    pds_endpoint: &str,
    par: &StoredParRequest,
) -> Result<String, OAuthAsError> {
    let op = "deny_authorize";
    store
        .delete_kv(TABLE_OAUTH_PAR_REQUESTS, &par.request_uri)
        .map_err(|err| OAuthAsError::storage(op, err))?;
    let mut redirect = Url::parse(&par.redirect_uri).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "stored redirect_uri is invalid")
            .with_source(err)
    })?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("error", "access_denied");
        if let Some(state) = par.state.as_deref() {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", &normalize_issuer_origin(pds_endpoint));
    }
    Ok(redirect.to_string())
}

pub fn exchange_code(
    store: &dyn PdsMetadataStore,
    input: &ExchangeCodeInput<'_>,
) -> Result<TokenOutput, OAuthAsError> {
    let op = "exchange_code";
    let origin = normalize_issuer_origin(input.pds_endpoint);
    let token_url = format!("{origin}/oauth/token");

    if let Err(err) =
        reject_private_key_jwt(op, input.client_assertion_type, input.client_assertion)
    {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(err.with_dpop_nonce(nonce));
    }

    let Some(proof_jwt) = input.dpop_header.filter(|v| !v.is_empty()) else {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(
            OAuthAsError::invalid_dpop_proof(op, "DPoP header is required").with_dpop_nonce(nonce),
        );
    };

    let (verified_dpop, fresh_nonce) = verify_dpop_proof(
        store,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &token_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    )?;

    validate_loopback_client_id(op, input.client_id)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let code_hash = sha256_base64url(op, input.code.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let Some(code_bytes) = store
        .get_kv(TABLE_OAUTH_AUTH_CODES, &code_hash)
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?
    else {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "authorization code is unknown or already consumed",
        )
        .with_dpop_nonce(fresh_nonce));
    };

    store
        .delete_kv(TABLE_OAUTH_AUTH_CODES, &code_hash)
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?;

    let stored: StoredAuthCode = serde_json::from_slice(&code_bytes).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            op,
            "failed to decode authorization code",
        )
        .with_source(err)
        .with_dpop_nonce(fresh_nonce.clone())
    })?;

    if input.now >= stored.expires_at {
        return Err(
            OAuthAsError::new(400, "invalid_grant", op, "authorization code has expired")
                .with_dpop_nonce(fresh_nonce),
        );
    }
    if stored.client_id != input.client_id || stored.redirect_uri != input.redirect_uri {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "client_id or redirect_uri does not match authorization code",
        )
        .with_dpop_nonce(fresh_nonce));
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "DPoP key thumbprint does not match PAR binding",
        )
        .with_dpop_nonce(fresh_nonce));
    }
    verify_pkce_s256(op, input.code_verifier, &stored.code_challenge)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    ensure_account_available(store, op, &stored.did, &fresh_nonce, || {
        OAuthAsError::new(400, "invalid_grant", op, "account is not available")
    })?;

    issue_token_pair(
        store,
        op,
        &origin,
        &stored.did,
        &stored.client_id,
        &stored.scope,
        &verified_dpop.jkt,
        input.now,
        fresh_nonce,
        &[],
    )
}

pub fn refresh_token(
    store: &dyn PdsMetadataStore,
    input: &RefreshTokenInput<'_>,
) -> Result<TokenOutput, OAuthAsError> {
    let op = "refresh_token";
    let origin = normalize_issuer_origin(input.pds_endpoint);
    let token_url = format!("{origin}/oauth/token");

    if let Err(err) =
        reject_private_key_jwt(op, input.client_assertion_type, input.client_assertion)
    {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(err.with_dpop_nonce(nonce));
    }

    let Some(proof_jwt) = input.dpop_header.filter(|v| !v.is_empty()) else {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
        return Err(
            OAuthAsError::invalid_dpop_proof(op, "DPoP header is required").with_dpop_nonce(nonce),
        );
    };

    let (verified_dpop, fresh_nonce) = verify_dpop_proof(
        store,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &token_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    )?;

    validate_loopback_client_id(op, input.client_id)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let old_refresh_hash = sha256_base64url(op, input.refresh_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let old_refresh_key = refresh_key(&old_refresh_hash);
    let Some(bytes) = store
        .get_kv(TABLE_OAUTH_TOKENS, &old_refresh_key)
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?
    else {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "refresh token is unknown or revoked",
        )
        .with_dpop_nonce(fresh_nonce));
    };

    let stored: StoredRefreshToken = serde_json::from_slice(&bytes).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to decode refresh token")
            .with_source(err)
            .with_dpop_nonce(fresh_nonce.clone())
    })?;

    if input.now >= stored.expires_at {
        let _ = store.apply_batch(&[
            MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: old_refresh_key,
            },
            MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: access_key(&stored.access_hash),
            },
        ]);
        return Err(
            OAuthAsError::new(400, "invalid_grant", op, "refresh token has expired")
                .with_dpop_nonce(fresh_nonce),
        );
    }
    if stored.client_id != input.client_id {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "client_id does not match refresh token",
        )
        .with_dpop_nonce(fresh_nonce));
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            op,
            "DPoP key thumbprint does not match refresh token binding",
        )
        .with_dpop_nonce(fresh_nonce));
    }
    ensure_account_available(store, op, &stored.did, &fresh_nonce, || {
        OAuthAsError::new(400, "invalid_grant", op, "account is not available")
    })?;

    let deletions = [
        MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: old_refresh_key,
        },
        MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: access_key(&stored.access_hash),
        },
    ];

    issue_token_pair(
        store,
        op,
        &origin,
        &stored.did,
        &stored.client_id,
        &stored.scope,
        &verified_dpop.jkt,
        input.now,
        fresh_nonce,
        &deletions,
    )
}

#[allow(clippy::too_many_arguments)]
fn issue_token_pair(
    store: &dyn PdsMetadataStore,
    operation: &'static str,
    origin: &str,
    did: &str,
    client_id: &str,
    scope: &str,
    dpop_jkt: &str,
    now: u64,
    fresh_nonce: String,
    preceding_ops: &[MetadataBatchOp],
) -> Result<TokenOutput, OAuthAsError> {
    let access_token = random_base64url_token(operation)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let refresh_token = random_base64url_token(operation)
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let access_hash = sha256_base64url(operation, access_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let refresh_hash = sha256_base64url(operation, refresh_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let access_record = StoredAccessToken {
        did: did.to_owned(),
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        dpop_jkt: dpop_jkt.to_owned(),
        refresh_hash: refresh_hash.clone(),
        expires_at: now.saturating_add(ACCESS_TOKEN_TTL_SECS),
    };
    let refresh_record = StoredRefreshToken {
        did: did.to_owned(),
        client_id: client_id.to_owned(),
        scope: scope.to_owned(),
        dpop_jkt: dpop_jkt.to_owned(),
        access_hash: access_hash.clone(),
        expires_at: now.saturating_add(REFRESH_TOKEN_TTL_SECS),
    };
    let access_bytes = serde_json::to_vec(&access_record).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            operation,
            "failed to encode access token",
        )
        .with_source(err)
        .with_dpop_nonce(fresh_nonce.clone())
    })?;
    let refresh_bytes = serde_json::to_vec(&refresh_record).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            operation,
            "failed to encode refresh token",
        )
        .with_source(err)
        .with_dpop_nonce(fresh_nonce.clone())
    })?;

    let mut batch = preceding_ops.to_vec();
    batch.push(MetadataBatchOp::Put {
        table: TABLE_OAUTH_TOKENS,
        key: access_key(&access_hash),
        value: access_bytes,
    });
    batch.push(MetadataBatchOp::Put {
        table: TABLE_OAUTH_TOKENS,
        key: refresh_key(&refresh_hash),
        value: refresh_bytes,
    });
    store.apply_batch(&batch).map_err(|err| {
        OAuthAsError::storage(operation, err).with_dpop_nonce(fresh_nonce.clone())
    })?;

    Ok(TokenOutput {
        access_token,
        refresh_token,
        token_type: "DPoP",
        expires_in: ACCESS_TOKEN_TTL_SECS,
        scope: scope.to_owned(),
        sub: did.to_owned(),
        iss: origin.to_owned(),
        dpop_nonce: fresh_nonce,
    })
}

pub fn revoke_token(
    store: &dyn PdsMetadataStore,
    raw_token: &str,
    now: u64,
) -> Result<String, OAuthAsError> {
    let op = "revoke_token";
    let fresh_nonce = issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, now)?;
    if raw_token.is_empty() {
        return Err(
            OAuthAsError::new(400, "invalid_request", op, "token parameter is required")
                .with_dpop_nonce(fresh_nonce),
        );
    }
    let token_hash = sha256_base64url(op, raw_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let mut deletions = Vec::new();

    if let Some(bytes) = store
        .get_kv(TABLE_OAUTH_TOKENS, &access_key(&token_hash))
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?
    {
        deletions.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: access_key(&token_hash),
        });
        if let Ok(record) = serde_json::from_slice::<StoredAccessToken>(&bytes) {
            deletions.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: refresh_key(&record.refresh_hash),
            });
        }
    }

    if let Some(bytes) = store
        .get_kv(TABLE_OAUTH_TOKENS, &refresh_key(&token_hash))
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?
    {
        deletions.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: refresh_key(&token_hash),
        });
        if let Ok(record) = serde_json::from_slice::<StoredRefreshToken>(&bytes) {
            deletions.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: access_key(&record.access_hash),
            });
        }
    }

    if !deletions.is_empty() {
        store
            .apply_batch(&deletions)
            .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?;
    }

    Ok(fresh_nonce)
}

const OAUTH_CAPABILITY_PREFIX: &str = "oauth:";

pub fn oauth_capability_identity(access_token: &str) -> Result<String, OAuthAsError> {
    let hash = sha256_base64url("oauth_capability_identity", access_token.as_bytes())?;
    Ok(format!("{OAUTH_CAPABILITY_PREFIX}{hash}"))
}

pub fn is_oauth_capability_active(
    store: &dyn PdsMetadataStore,
    did: &str,
    capability_identity: &str,
    now: u64,
) -> Result<Option<bool>, OAuthAsError> {
    let op = "is_oauth_capability_active";
    let Some(token_hash) = capability_identity.strip_prefix(OAUTH_CAPABILITY_PREFIX) else {
        return Ok(None);
    };
    let Some(bytes) = store
        .get_kv(TABLE_OAUTH_TOKENS, &access_key(token_hash))
        .map_err(|err| OAuthAsError::storage(op, err))?
    else {
        return Ok(Some(false));
    };
    let stored: StoredAccessToken = serde_json::from_slice(&bytes).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to decode access token").with_source(err)
    })?;
    if stored.did != did || now >= stored.expires_at {
        return Ok(Some(false));
    }
    match ensure_account_available(store, op, &stored.did, "", || {
        OAuthAsError::invalid_token(op, "account is not available")
    }) {
        Ok(()) => Ok(Some(true)),
        Err(err) if err.status == 401 => Ok(Some(false)),
        Err(err) => Err(err),
    }
}

pub fn authenticate_dpop_access_token(
    store: &dyn PdsMetadataStore,
    access_token: &str,
    dpop_header: Option<&str>,
    expected_method: &str,
    expected_url: &str,
    now: u64,
) -> Result<AuthenticatedDpopAccess, OAuthAsError> {
    let op = "authenticate_dpop_access_token";
    let Some(proof_jwt) = dpop_header.filter(|v| !v.is_empty()) else {
        let nonce = issue_dpop_nonce(store, DpopNonceNamespace::ResourceServer, now)?;
        return Err(
            OAuthAsError::new(401, "invalid_dpop_proof", op, "DPoP header is required")
                .with_www_authenticate("DPoP error=\"invalid_dpop_proof\"")
                .with_dpop_nonce(nonce),
        );
    };

    let (verified_dpop, fresh_nonce) = verify_dpop_proof(
        store,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method,
            expected_url,
            namespace: DpopNonceNamespace::ResourceServer,
            expected_access_token: Some(access_token),
            now,
        },
    )?;

    let token_hash = sha256_base64url(op, access_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let Some(bytes) = store
        .get_kv(TABLE_OAUTH_TOKENS, &access_key(&token_hash))
        .map_err(|err| OAuthAsError::storage(op, err).with_dpop_nonce(fresh_nonce.clone()))?
    else {
        return Err(
            OAuthAsError::invalid_token(op, "access token is unknown or revoked")
                .with_dpop_nonce(fresh_nonce),
        );
    };
    let stored: StoredAccessToken = serde_json::from_slice(&bytes).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to decode access token")
            .with_source(err)
            .with_dpop_nonce(fresh_nonce.clone())
    })?;
    if now >= stored.expires_at {
        return Err(OAuthAsError::invalid_token(op, "access token has expired")
            .with_dpop_nonce(fresh_nonce));
    }
    if stored.dpop_jkt != verified_dpop.jkt {
        return Err(OAuthAsError::invalid_token(
            op,
            "DPoP key thumbprint does not match access token binding",
        )
        .with_dpop_nonce(fresh_nonce));
    }
    ensure_account_available(store, op, &stored.did, &fresh_nonce, || {
        OAuthAsError::invalid_token(op, "account is not available")
    })?;

    Ok(AuthenticatedDpopAccess {
        did: stored.did,
        client_id: stored.client_id,
        scope: stored.scope,
        dpop_nonce: fresh_nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_ports::MemoryMetadataStore;
    use serde_json::json;

    fn seed_active_account(store: &MemoryMetadataStore, did: &str, handle: &str, origin: &str) {
        let did_val = neco_atproto_core::Did::new(did).unwrap();
        let availability =
            crate::account::AccountAvailability::from_wire(&did_val, origin, true, None, 1)
                .unwrap();
        let bytes = serde_json::to_vec(&json!({
            "did": did,
            "handle": handle,
            "passwordHash": "test-hash",
            "hosted": true,
            "availability": availability,
            "lifecycle": "EmbeddedPdsActive",
            "lifecycleRevision": 1,
        }))
        .unwrap();
        store.put_kv(TABLE_ACCOUNTS, did, &bytes).unwrap();
    }

    fn sign_dpop(
        secret: &neco_p256::SecretKey,
        htm: &str,
        htu: &str,
        iat: u64,
        jti: &str,
        nonce: Option<&str>,
        access_token: Option<&str>,
    ) -> String {
        let (x, y) =
            crate::oauth::dpop::decompress_p256_sec1(&secret.public_key().unwrap().to_sec1_bytes());
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": neco_base64::encode_url(&x),
                "y": neco_base64::encode_url(&y),
            }
        });
        let mut claims = json!({
            "htm": htm,
            "htu": htu,
            "iat": iat,
            "jti": jti,
        });
        if let Some(n) = nonce {
            claims["nonce"] = json!(n);
        }
        if let Some(token) = access_token {
            claims["ath"] = json!(sha256_base64url("test", token.as_bytes()).unwrap());
        }
        let h = neco_base64::encode_url(&serde_json::to_vec(&header).unwrap());
        let c = neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{h}.{c}");
        let digest = neco_sha2::Sha256::digest(signing_input.as_bytes()).unwrap();
        let sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();
        format!("{signing_input}.{}", neco_base64::encode_url(&sig))
    }

    #[test]
    fn full_service_lifecycle_code_exchange_refresh_and_revoke() {
        let store = MemoryMetadataStore::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&store, "did:plc:alice", "alice.test", origin);
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();

        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let par_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-par-1",
            Some(&nonce),
            None,
        );
        let par_out = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: Some("state-123"),
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: Some("alice.test"),
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();

        let view = prepare_authorize(&store, client_id, &par_out.request_uri, now).unwrap();
        let par_record = validate_authorize_csrf(
            &store,
            client_id,
            &par_out.request_uri,
            &view.csrf_token,
            now,
        )
        .unwrap();
        let redirect_url =
            approve_authorize(&store, origin, &par_record, "did:plc:alice", now).unwrap();
        let parsed = Url::parse(&redirect_url).unwrap();
        let code = parsed
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        let token_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-tok-1",
            Some(&par_out.dpop_nonce),
            None,
        );
        let tok = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&token_proof),
                client_id,
                redirect_uri,
                code: &code,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();
        assert_eq!(tok.sub, "did:plc:alice");

        let reuse_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-tok-2",
            Some(&tok.dpop_nonce),
            None,
        );
        let reuse_err = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&reuse_proof),
                client_id,
                redirect_uri,
                code: &code,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(reuse_err.code, "invalid_grant");

        let refresh_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-ref-1",
            reuse_err.dpop_nonce.as_deref(),
            None,
        );
        let refreshed = refresh_token(
            &store,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&refresh_proof),
                client_id,
                refresh_token: &tok.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();
        assert_ne!(refreshed.refresh_token, tok.refresh_token);

        let old_refresh_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-ref-2",
            Some(&refreshed.dpop_nonce),
            None,
        );
        let old_refresh_err = refresh_token(
            &store,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&old_refresh_proof),
                client_id,
                refresh_token: &tok.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(old_refresh_err.code, "invalid_grant");

        revoke_token(&store, &refreshed.refresh_token, now).unwrap();
        let rs_nonce = issue_dpop_nonce(&store, DpopNonceNamespace::ResourceServer, now).unwrap();
        let rs_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            now,
            "jti-rs-1",
            Some(&rs_nonce),
            Some(&refreshed.access_token),
        );
        let revoked_err = authenticate_dpop_access_token(
            &store,
            &refreshed.access_token,
            Some(&rs_proof),
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            now,
        )
        .unwrap_err();
        assert_eq!(revoked_err.status, 401);
        assert_eq!(revoked_err.code, "invalid_token");
    }

    #[test]
    fn expired_access_token_is_rejected() {
        let store = MemoryMetadataStore::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&store, "did:plc:alice", "alice.test", origin);
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();

        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let par_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-exp-par",
            Some(&nonce),
            None,
        );
        let par_out = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: None,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: None,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();
        let view = prepare_authorize(&store, client_id, &par_out.request_uri, now).unwrap();
        let par_record = validate_authorize_csrf(
            &store,
            client_id,
            &par_out.request_uri,
            &view.csrf_token,
            now,
        )
        .unwrap();
        let redirect_url =
            approve_authorize(&store, origin, &par_record, "did:plc:alice", now).unwrap();
        let code = Url::parse(&redirect_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let token_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-exp-tok",
            Some(&par_out.dpop_nonce),
            None,
        );
        let tok = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&token_proof),
                client_id,
                redirect_uri,
                code: &code,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();

        let later = now + ACCESS_TOKEN_TTL_SECS + 1;
        let rs_nonce = issue_dpop_nonce(&store, DpopNonceNamespace::ResourceServer, later).unwrap();
        let rs_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            later,
            "jti-exp-rs",
            Some(&rs_nonce),
            Some(&tok.access_token),
        );
        let err = authenticate_dpop_access_token(
            &store,
            &tok.access_token,
            Some(&rs_proof),
            "POST",
            "http://127.0.0.1:2583/xrpc/com.atproto.repo.createRecord",
            later,
        )
        .unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(err.code, "invalid_token");
    }

    #[test]
    fn expired_par_and_expired_auth_code_are_rejected() {
        let store = MemoryMetadataStore::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&store, "did:plc:alice", "alice.test", origin);
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();

        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let par_proof_1 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-exp-par-1",
            Some(&nonce),
            None,
        );
        let par_out_1 = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof_1),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: None,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: None,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();

        let par_expired = prepare_authorize(
            &store,
            client_id,
            &par_out_1.request_uri,
            now + PAR_TTL_SECS + 1,
        )
        .unwrap_err();
        assert_eq!(par_expired.status, 400);
        assert_eq!(par_expired.code, "invalid_request");

        let par_proof_2 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-exp-par-2",
            Some(&par_out_1.dpop_nonce),
            None,
        );
        let par_out_2 = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof_2),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto",
                state: None,
                code_challenge: &challenge,
                code_challenge_method: "S256",
                login_hint: None,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();
        let view = prepare_authorize(&store, client_id, &par_out_2.request_uri, now).unwrap();
        let par_record = validate_authorize_csrf(
            &store,
            client_id,
            &par_out_2.request_uri,
            &view.csrf_token,
            now,
        )
        .unwrap();
        let redirect_url =
            approve_authorize(&store, origin, &par_record, "did:plc:alice", now).unwrap();
        let code = Url::parse(&redirect_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        let later = now + AUTH_CODE_TTL_SECS + 1;
        let tok_nonce =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, later).unwrap();
        let tok_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            later,
            "jti-exp-code-tok",
            Some(&tok_nonce),
            None,
        );
        let code_expired = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&tok_proof),
                client_id,
                redirect_uri,
                code: &code,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now: later,
            },
        )
        .unwrap_err();
        assert_eq!(code_expired.status, 400);
        assert_eq!(code_expired.code, "invalid_grant");
    }

    #[test]
    fn client_id_redirect_uri_and_refresh_jkt_mismatches_are_rejected() {
        let store = MemoryMetadataStore::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&store, "did:plc:alice", "alice.test", origin);
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let other_secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let other_redirect_uri = "http://127.0.0.1:9009/cb";
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let other_client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9009%2Fcb&scope=atproto";
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();

        let mut next_nonce =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();

        let issue_code = |jti: &str, nonce: &str| -> (String, String, String) {
            let proof = sign_dpop(
                &secret,
                "POST",
                "http://127.0.0.1:2583/oauth/par",
                now,
                jti,
                Some(nonce),
                None,
            );
            let par_out = create_par(
                &store,
                &ParInput {
                    pds_endpoint: origin,
                    dpop_header: Some(&proof),
                    response_type: "code",
                    client_id,
                    redirect_uri,
                    scope: "atproto",
                    state: None,
                    code_challenge: &challenge,
                    code_challenge_method: "S256",
                    login_hint: None,
                    client_assertion_type: None,
                    client_assertion: None,
                    now,
                },
            )
            .unwrap();
            let wrong_auth_client =
                prepare_authorize(&store, other_client_id, &par_out.request_uri, now).unwrap_err();
            assert_eq!(wrong_auth_client.code, "invalid_request");

            let view = prepare_authorize(&store, client_id, &par_out.request_uri, now).unwrap();
            let par_rec = validate_authorize_csrf(
                &store,
                client_id,
                &par_out.request_uri,
                &view.csrf_token,
                now,
            )
            .unwrap();
            let redir = approve_authorize(&store, origin, &par_rec, "did:plc:alice", now).unwrap();
            let code = Url::parse(&redir)
                .unwrap()
                .query_pairs()
                .find(|(k, _)| k == "code")
                .map(|(_, v)| v.into_owned())
                .unwrap();
            (par_out.request_uri, code, par_out.dpop_nonce)
        };

        let (_r1, code1, n1) = issue_code("jti-mm-par-1", &next_nonce);
        let p_wrong_cid = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-mm-cid",
            Some(&n1),
            None,
        );
        let err_cid = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&p_wrong_cid),
                client_id: other_client_id,
                redirect_uri,
                code: &code1,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(err_cid.code, "invalid_grant");
        next_nonce = err_cid.dpop_nonce.unwrap();

        let (_r2, code2, n2) = issue_code("jti-mm-par-2", &next_nonce);
        let p_wrong_redir = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-mm-redir",
            Some(&n2),
            None,
        );
        let err_redir = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&p_wrong_redir),
                client_id,
                redirect_uri: other_redirect_uri,
                code: &code2,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(err_redir.code, "invalid_grant");
        next_nonce = err_redir.dpop_nonce.unwrap();

        let (_r3, code3, n3) = issue_code("jti-mm-par-3", &next_nonce);
        let p_good = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-mm-good",
            Some(&n3),
            None,
        );
        let tok = exchange_code(
            &store,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&p_good),
                client_id,
                redirect_uri,
                code: &code3,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();

        let cap = oauth_capability_identity(&tok.access_token).unwrap();
        assert_eq!(
            is_oauth_capability_active(&store, "did:plc:alice", &cap, now).unwrap(),
            Some(true)
        );
        assert_eq!(
            is_oauth_capability_active(&store, "did:plc:other", &cap, now).unwrap(),
            Some(false)
        );
        assert_eq!(
            is_oauth_capability_active(&store, "did:plc:alice", "bearer-hash", now).unwrap(),
            None
        );

        let p_ref_wrong_cid = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-mm-ref-cid",
            Some(&tok.dpop_nonce),
            None,
        );
        let err_ref_cid = refresh_token(
            &store,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&p_ref_wrong_cid),
                client_id: other_client_id,
                refresh_token: &tok.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(err_ref_cid.code, "invalid_grant");

        let p_ref_wrong_jkt = sign_dpop(
            &other_secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-mm-ref-jkt",
            err_ref_cid.dpop_nonce.as_deref(),
            None,
        );
        let err_ref_jkt = refresh_token(
            &store,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&p_ref_wrong_jkt),
                client_id,
                refresh_token: &tok.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(err_ref_jkt.code, "invalid_grant");
    }
}
