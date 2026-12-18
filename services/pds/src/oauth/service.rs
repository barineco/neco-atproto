use serde::{Deserialize, Serialize};
use url::Url;

use crate::oauth::dpop::{
    issue_dpop_nonce, parse_and_verify_dpop_proof_crypto, DpopNonceNamespace,
    DpopVerificationRequest,
};
use crate::oauth::metadata::normalize_issuer_origin;
use crate::oauth::{constant_time_eq, random_base64url_token, sha256_base64url, OAuthAsError};
use crate::storage_ports::{PdsMetadataRead, StorageError, TABLE_ACCOUNTS, TABLE_OAUTH_TOKENS};
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::oauth::{
    decide_approve_authorize, decide_authenticate_dpop_access_token, decide_create_par,
    decide_deny_authorize, decide_exchange_code, decide_prepare_authorize, decide_refresh_token,
    decide_revoke_token, decide_save_par_request, decide_validate_authorize_csrf,
    oauth_refusal_to_error, transaction_failure_to_oauth_error, ApproveAuthorizeInput,
    ExpectedParStage,
};
use crate::write_transaction::{OAuthKeyTarget, Operation, Outcome, TransactionTarget};
use crate::AdminSettings;

pub const PAR_TTL_SECS: u64 = 120;
pub const CONSENT_TTL_SECS: u64 = 300;
pub const AUTH_CODE_TTL_SECS: u64 = 300;
pub const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
pub const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticatedAuthorizeSubject {
    pub did: String,
    pub handle: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum AuthorizeStage {
    #[default]
    SignIn,
    Consent {
        subject: AuthenticatedAuthorizeSubject,
        tx_hash: String,
    },
}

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
    #[serde(default)]
    pub max_expires_at: u64,
    #[serde(default)]
    pub stage: AuthorizeStage,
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
pub(crate) struct StoredAccessToken {
    pub(crate) did: String,
    pub(crate) client_id: String,
    pub(crate) scope: String,
    pub(crate) dpop_jkt: String,
    pub(crate) refresh_hash: String,
    pub(crate) expires_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredRefreshToken {
    pub(crate) did: String,
    pub(crate) client_id: String,
    pub(crate) scope: String,
    pub(crate) dpop_jkt: String,
    pub(crate) access_hash: String,
    pub(crate) expires_at: u64,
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
pub enum AuthorizeViewStage {
    SignIn,
    Consent {
        subject: AuthenticatedAuthorizeSubject,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeView {
    pub request_uri: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub login_hint: Option<String>,
    pub csrf_token: String,
    pub stage: AuthorizeViewStage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrepareAuthorizeOutcome {
    Ready(AuthorizeView),
    ConsentSessionMismatch { client_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentTransition {
    pub view: AuthorizeView,
    pub consent_cookie_token: String,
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

pub(crate) fn access_key(hash: &str) -> String {
    format!("access:{hash}")
}

pub(crate) fn refresh_key(hash: &str) -> String {
    format!("refresh:{hash}")
}

#[derive(Deserialize)]
struct DidRecord {
    did: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CollectedOAuthKeys {
    pub(crate) token_keys: Vec<String>,
    pub(crate) auth_code_keys: Vec<String>,
    pub(crate) par_keys: Vec<String>,
}

pub(crate) fn collect_oauth_keys_from_entries(
    token_entries: &[(String, Vec<u8>)],
    auth_code_entries: &[(String, Vec<u8>)],
    par_entries: &[(String, Vec<u8>)],
    did: &str,
) -> Result<CollectedOAuthKeys, StorageError> {
    let mut token_keys = Vec::new();
    for (key, bytes) in token_entries {
        let record: DidRecord = serde_json::from_slice(bytes).map_err(|err| {
            StorageError::new(
                "decode oauth token",
                key.clone(),
                crate::storage_ports::StorageErrorKind::Decode,
                "failed to decode OAuth token record",
            )
            .with_source(err)
        })?;
        if record.did == did {
            token_keys.push(key.clone());
        }
    }
    token_keys.sort();
    let mut auth_code_keys = Vec::new();
    for (key, bytes) in auth_code_entries {
        let record: DidRecord = serde_json::from_slice(bytes).map_err(|err| {
            StorageError::new(
                "decode oauth auth code",
                key.clone(),
                crate::storage_ports::StorageErrorKind::Decode,
                "failed to decode OAuth auth code record",
            )
            .with_source(err)
        })?;
        if record.did == did {
            auth_code_keys.push(key.clone());
        }
    }
    auth_code_keys.sort();
    let mut par_keys = Vec::new();
    for (key, bytes) in par_entries {
        let record: StoredParRequest = serde_json::from_slice(bytes).map_err(|err| {
            StorageError::new(
                "decode oauth par request",
                key.clone(),
                crate::storage_ports::StorageErrorKind::Decode,
                "failed to decode OAuth PAR request record",
            )
            .with_source(err)
        })?;
        if matches!(&record.stage, AuthorizeStage::Consent { subject, .. } if subject.did == did) {
            par_keys.push(key.clone());
        }
    }
    par_keys.sort();
    Ok(CollectedOAuthKeys {
        token_keys,
        auth_code_keys,
        par_keys,
    })
}

#[cfg(test)]
pub(crate) fn collect_oauth_keys_for_did(
    store: &dyn PdsMetadataRead,
    did: &str,
) -> Result<CollectedOAuthKeys, StorageError> {
    use crate::storage_ports::{TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_PAR_REQUESTS};
    let token_entries = store.list_kv(TABLE_OAUTH_TOKENS)?;
    let auth_code_entries = store.list_kv(TABLE_OAUTH_AUTH_CODES)?;
    let par_entries = store.list_kv(TABLE_OAUTH_PAR_REQUESTS)?;
    collect_oauth_keys_from_entries(&token_entries, &auth_code_entries, &par_entries, did)
}

fn attach_optional_nonce(err: OAuthAsError, fresh_nonce: Option<&str>) -> OAuthAsError {
    match fresh_nonce {
        Some(nonce) => err.with_dpop_nonce(nonce.to_owned()),
        None => err,
    }
}

fn ensure_account_available(
    store: &dyn PdsMetadataRead,
    operation: &'static str,
    did: &str,
    fresh_nonce: Option<&str>,
    unavailable_error: impl FnOnce() -> OAuthAsError,
) -> Result<(), OAuthAsError> {
    let Some(account_bytes) = store
        .get_kv(TABLE_ACCOUNTS, did)
        .map_err(|err| attach_optional_nonce(OAuthAsError::storage(operation, err), fresh_nonce))?
    else {
        return Err(attach_optional_nonce(unavailable_error(), fresh_nonce));
    };
    let account = crate::core::PdsCore::decode_account_bytes(&account_bytes).map_err(|err| {
        attach_optional_nonce(
            OAuthAsError::new(500, "server_error", operation, "failed to decode account")
                .with_source(err),
            fresh_nonce,
        )
    })?;
    if account.credentials_revoked
        || !account.availability.is_available()
        || account.availability.policy() != crate::account::AccountStatusPolicy::Normal
    {
        return Err(attach_optional_nonce(unavailable_error(), fresh_nonce));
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
    store: &PdsStoreAdapter,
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

    let parsed_dpop = match parse_and_verify_dpop_proof_crypto(
        op,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &par_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            let fresh_nonce =
                issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
            return Err(err.with_dpop_nonce(fresh_nonce));
        }
    };

    let fresh_nonce = random_base64url_token(op)?;
    let request_id =
        random_base64url_token(op).map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let request_uri = format!("urn:ietf:params:oauth:request_uri:{request_id}");
    let csrf_token =
        random_base64url_token(op).map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(request_uri.clone())),
            |view| {
                decide_create_par(
                    view,
                    &parsed_dpop,
                    &fresh_nonce,
                    input,
                    request_uri.clone(),
                    csrf_token.clone(),
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(output) => Ok(output),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub(crate) fn verify_consent_cookie(
    operation: &'static str,
    consent_cookie: Option<&str>,
    expected_tx_hash: &str,
) -> Result<bool, OAuthAsError> {
    let Some(token) = consent_cookie.filter(|value| !value.is_empty()) else {
        return Ok(false);
    };
    let computed = sha256_base64url(operation, token.as_bytes())?;
    Ok(constant_time_eq(
        computed.as_bytes(),
        expected_tx_hash.as_bytes(),
    ))
}

pub(crate) fn authorize_view_from_par(
    par: StoredParRequest,
    stage: AuthorizeViewStage,
) -> AuthorizeView {
    AuthorizeView {
        request_uri: par.request_uri,
        client_id: par.client_id,
        redirect_uri: par.redirect_uri,
        scope: par.scope,
        login_hint: par.login_hint,
        csrf_token: par.csrf_token,
        stage,
    }
}

pub fn prepare_authorize(
    store: &PdsStoreAdapter,
    admin_settings: &AdminSettings,
    client_id: &str,
    request_uri: &str,
    consent_cookie: Option<&str>,
    now: u64,
) -> Result<PrepareAuthorizeOutcome, OAuthAsError> {
    let op = "prepare_authorize";
    let admin_config = admin_settings.to_admin_config();
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(request_uri.to_owned())),
            |view| {
                decide_prepare_authorize(
                    view,
                    &admin_config,
                    client_id,
                    request_uri,
                    consent_cookie,
                    now,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(ready) => Ok(ready),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn advance_authorize_to_consent(
    store: &PdsStoreAdapter,
    mut par: StoredParRequest,
    subject: AuthenticatedAuthorizeSubject,
    now: u64,
) -> Result<ConsentTransition, OAuthAsError> {
    let op = "advance_authorize_to_consent";
    if !matches!(par.stage, AuthorizeStage::SignIn) {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "sign-in is only valid before advancing to consent",
        ));
    }
    let new_csrf = random_base64url_token(op)?;
    let tx_token = random_base64url_token(op)?;
    let tx_hash = sha256_base64url(op, tx_token.as_bytes())?;
    let cap = if par.max_expires_at == 0 {
        par.expires_at.saturating_add(CONSENT_TTL_SECS)
    } else {
        par.max_expires_at
    };
    par.max_expires_at = cap;
    par.csrf_token = new_csrf;
    par.expires_at = par
        .expires_at
        .max(now.saturating_add(CONSENT_TTL_SECS))
        .min(cap);
    par.stage = AuthorizeStage::Consent {
        subject: subject.clone(),
        tx_hash,
    };
    let encoded = serde_json::to_vec(&par).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to encode PAR request").with_source(err)
    })?;
    let client_id = par.client_id.clone();
    let request_uri = par.request_uri.clone();
    let transition = ConsentTransition {
        view: authorize_view_from_par(par, AuthorizeViewStage::Consent { subject }),
        consent_cookie_token: tx_token,
    };
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(request_uri.clone())),
            |view| {
                decide_save_par_request(
                    view,
                    &client_id,
                    &request_uri,
                    ExpectedParStage::SignIn,
                    now,
                    encoded.clone(),
                    transition,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(transition) => Ok(transition),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn reset_authorize_to_signin(
    store: &PdsStoreAdapter,
    mut par: StoredParRequest,
    consent_cookie: Option<&str>,
    now: u64,
) -> Result<AuthorizeView, OAuthAsError> {
    let op = "reset_authorize_to_signin";
    let AuthorizeStage::Consent { tx_hash, .. } = &par.stage else {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "account switching is only valid during the consent step",
        ));
    };
    let tx_hash = tx_hash.clone();
    if !verify_consent_cookie(op, consent_cookie, &tx_hash)? {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "consent session cookie is missing or invalid",
        ));
    }
    par.stage = AuthorizeStage::SignIn;
    par.csrf_token = random_base64url_token(op)?;
    let encoded = serde_json::to_vec(&par).map_err(|err| {
        OAuthAsError::new(500, "server_error", op, "failed to encode PAR request").with_source(err)
    })?;
    let client_id = par.client_id.clone();
    let request_uri = par.request_uri.clone();
    let view_out = authorize_view_from_par(par, AuthorizeViewStage::SignIn);
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(request_uri.clone())),
            |view| {
                decide_save_par_request(
                    view,
                    &client_id,
                    &request_uri,
                    ExpectedParStage::Consent { tx_hash: &tx_hash },
                    now,
                    encoded.clone(),
                    view_out,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(view) => Ok(view),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn validate_authorize_csrf(
    store: &PdsStoreAdapter,
    client_id: &str,
    request_uri: &str,
    csrf_token: &str,
    now: u64,
) -> Result<StoredParRequest, OAuthAsError> {
    let op = "validate_authorize_csrf";
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(request_uri.to_owned())),
            |view| decide_validate_authorize_csrf(view, client_id, request_uri, csrf_token, now),
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(par) => Ok(par),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub(crate) fn build_authorize_redirect_url(
    operation: &'static str,
    redirect_uri: &str,
    pds_endpoint: &str,
    state: Option<&str>,
    outcome_key: &str,
    outcome_value: &str,
) -> Result<String, OAuthAsError> {
    let mut redirect = Url::parse(redirect_uri).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            operation,
            "stored redirect_uri is invalid",
        )
        .with_source(err)
    })?;
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair(outcome_key, outcome_value);
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", &normalize_issuer_origin(pds_endpoint));
    }
    Ok(redirect.to_string())
}

pub fn approve_authorize(
    store: &PdsStoreAdapter,
    admin_settings: &AdminSettings,
    pds_endpoint: &str,
    par: &StoredParRequest,
    consent_cookie: Option<&str>,
    now: u64,
) -> Result<String, OAuthAsError> {
    let op = "approve_authorize";
    let admin_config = admin_settings.to_admin_config();
    let AuthorizeStage::Consent { subject, tx_hash } = &par.stage else {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "sign-in step must be completed before approving authorization",
        ));
    };
    if !verify_consent_cookie(op, consent_cookie, tx_hash)? {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            op,
            "consent session cookie is missing or invalid",
        ));
    }
    let code = random_base64url_token(op)?;
    let code_hash = sha256_base64url(op, code.as_bytes())?;
    let stored_code = StoredAuthCode {
        did: subject.did.clone(),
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
    let input = ApproveAuthorizeInput {
        admin_config: &admin_config,
        pds_endpoint,
        par,
        subject,
        tx_hash,
        now,
        code: &code,
        code_hash: &code_hash,
        encoded_code,
    };
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(par.request_uri.clone())),
            |view| decide_approve_authorize(view, &input),
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(location) => Ok(location),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn deny_authorize(
    store: &PdsStoreAdapter,
    pds_endpoint: &str,
    par: &StoredParRequest,
    consent_cookie: Option<&str>,
) -> Result<String, OAuthAsError> {
    let op = "deny_authorize";
    if let AuthorizeStage::Consent { tx_hash, .. } = &par.stage {
        if !verify_consent_cookie(op, consent_cookie, tx_hash)? {
            return Err(OAuthAsError::new(
                400,
                "invalid_request",
                op,
                "consent session cookie is missing or invalid",
            ));
        }
    }
    let redirect_location = build_authorize_redirect_url(
        op,
        &par.redirect_uri,
        pds_endpoint,
        par.state.as_deref(),
        "error",
        "access_denied",
    )?;
    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::ParRequest(par.request_uri.clone())),
            |view| decide_deny_authorize(view, &par.request_uri, redirect_location.clone()),
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, None))?;
    match outcome {
        Outcome::Admit(location) => Ok(location),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn exchange_code(
    store: &PdsStoreAdapter,
    admin_settings: &AdminSettings,
    input: &ExchangeCodeInput<'_>,
) -> Result<TokenOutput, OAuthAsError> {
    let op = "exchange_code";
    let admin_config = admin_settings.to_admin_config();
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

    let parsed_dpop = match parse_and_verify_dpop_proof_crypto(
        op,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &token_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            let fresh_nonce =
                issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
            return Err(err.with_dpop_nonce(fresh_nonce));
        }
    };

    let fresh_nonce = random_base64url_token(op)?;
    let code_hash = sha256_base64url(op, input.code.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;

    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::AuthCode(code_hash.clone())),
            |view| {
                decide_exchange_code(
                    view,
                    &admin_config,
                    &origin,
                    &parsed_dpop,
                    &fresh_nonce,
                    &code_hash,
                    input,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(output) => Ok(output),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn refresh_token(
    store: &PdsStoreAdapter,
    admin_settings: &AdminSettings,
    input: &RefreshTokenInput<'_>,
) -> Result<TokenOutput, OAuthAsError> {
    let op = "refresh_token";
    let admin_config = admin_settings.to_admin_config();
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

    let parsed_dpop = match parse_and_verify_dpop_proof_crypto(
        op,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method: "POST",
            expected_url: &token_url,
            namespace: DpopNonceNamespace::AuthorizationServer,
            expected_access_token: None,
            now: input.now,
        },
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            let fresh_nonce =
                issue_dpop_nonce(store, DpopNonceNamespace::AuthorizationServer, input.now)?;
            return Err(err.with_dpop_nonce(fresh_nonce));
        }
    };

    let fresh_nonce = random_base64url_token(op)?;
    let old_refresh_hash = sha256_base64url(op, input.refresh_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let old_refresh_key = refresh_key(&old_refresh_hash);

    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::Token(old_refresh_key.clone())),
            |view| {
                decide_refresh_token(
                    view,
                    &admin_config,
                    &origin,
                    &parsed_dpop,
                    &fresh_nonce,
                    &old_refresh_key,
                    input,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(output) => Ok(output),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

pub fn revoke_token(
    store: &PdsStoreAdapter,
    raw_token: &str,
    now: u64,
) -> Result<String, OAuthAsError> {
    let op = "revoke_token";
    let fresh_nonce = random_base64url_token(op)?;
    let token_hash = if raw_token.is_empty() {
        None
    } else {
        Some(
            sha256_base64url(op, raw_token.as_bytes())
                .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?,
        )
    };
    let target_key = token_hash
        .as_deref()
        .map(refresh_key)
        .unwrap_or_else(|| "revoke:empty".to_owned());

    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::Token(target_key)),
            |view| decide_revoke_token(view, fresh_nonce.clone(), token_hash.as_deref(), now),
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(nonce) => Ok(nonce),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

const OAUTH_CAPABILITY_PREFIX: &str = "oauth:";

pub fn oauth_capability_identity(access_token: &str) -> Result<String, OAuthAsError> {
    let hash = sha256_base64url("oauth_capability_identity", access_token.as_bytes())?;
    Ok(format!("{OAUTH_CAPABILITY_PREFIX}{hash}"))
}

pub(crate) fn is_oauth_capability_active(
    store: &dyn PdsMetadataRead,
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
    match ensure_account_available(store, op, &stored.did, None, || {
        OAuthAsError::invalid_token(op, "account is not available")
    }) {
        Ok(()) => Ok(Some(true)),
        Err(err) if err.status == 401 => Ok(Some(false)),
        Err(err) => Err(err),
    }
}

pub fn authenticate_dpop_access_token(
    store: &PdsStoreAdapter,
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

    let parsed_dpop = match parse_and_verify_dpop_proof_crypto(
        op,
        &DpopVerificationRequest {
            proof_jwt,
            expected_method,
            expected_url,
            namespace: DpopNonceNamespace::ResourceServer,
            expected_access_token: Some(access_token),
            now,
        },
    ) {
        Ok(parsed) => parsed,
        Err(err) => {
            let fresh_nonce = issue_dpop_nonce(store, DpopNonceNamespace::ResourceServer, now)?;
            let adjusted = if err.status == 400 {
                OAuthAsError {
                    status: 401,
                    code: "invalid_dpop_proof",
                    www_authenticate: Some("DPoP error=\"invalid_dpop_proof\"".to_owned()),
                    ..err
                }
            } else {
                err
            };
            return Err(adjusted.with_dpop_nonce(fresh_nonce));
        }
    };

    let fresh_nonce = random_base64url_token(op)?;
    let token_hash = sha256_base64url(op, access_token.as_bytes())
        .map_err(|err| err.with_dpop_nonce(fresh_nonce.clone()))?;
    let acc_key = access_key(&token_hash);

    let outcome = store
        .transact(
            Operation::OAuthRecords,
            TransactionTarget::OAuth(OAuthKeyTarget::Token(acc_key.clone())),
            |view| {
                decide_authenticate_dpop_access_token(
                    view,
                    &parsed_dpop,
                    &fresh_nonce,
                    &acc_key,
                    now,
                )
            },
        )
        .map_err(|err| transaction_failure_to_oauth_error(op, err, Some(fresh_nonce.clone())))?;

    match outcome {
        Outcome::Admit(access) => Ok(access),
        Outcome::Refuse(refusal) => Err(oauth_refusal_to_error(op, refusal)),
    }
}

#[cfg(test)]
mod tests {
    use crate::storage_ports::PdsMetadataWrite;
    use std::sync::Arc;

    use super::*;
    use crate::persistent_state::SharedBlockStore;
    use crate::storage_ports::{
        MemoryBlobStore, MemoryMetadataStore, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_PAR_REQUESTS,
    };
    use serde_json::json;

    fn adapter_from_memory(meta: Arc<MemoryMetadataStore>) -> PdsStoreAdapter {
        PdsStoreAdapter::from_parts(
            meta as Arc<dyn crate::storage_ports::PdsMetadataWrite>,
            Arc::new(MemoryBlobStore::new()),
            SharedBlockStore::in_memory(),
        )
        .expect("from_parts")
    }

    fn find_storage_error<'a>(
        err: &'a (dyn std::error::Error + 'static),
    ) -> Option<&'a StorageError> {
        let mut current = err.source();
        while let Some(source) = current {
            if let Some(storage) = source.downcast_ref::<StorageError>() {
                return Some(storage);
            }
            current = source.source();
        }
        None
    }

    fn seed_active_account(store: &MemoryMetadataStore, did: &str, handle: &str, origin: &str) {
        let did_val = neco_atproto_core::Did::new(did).unwrap();
        let declaration =
            crate::account_lifecycle::AccountDeclaration::initial(did_val, origin).unwrap();
        let bytes = serde_json::to_vec(&json!({
            "did": did,
            "handle": handle,
            "passwordHash": "test-hash",
            "indexedAt": "2026-07-17T00:00:00Z",
            "hosted": true,
            "stateDeclaration": declaration,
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

    #[allow(clippy::too_many_arguments)]
    fn complete_two_step_authorize(
        store: &PdsStoreAdapter,
        admin_config: &AdminSettings,
        origin: &str,
        client_id: &str,
        request_uri: &str,
        did: &str,
        handle: &str,
        now: u64,
    ) -> String {
        let prepared =
            prepare_authorize(store, admin_config, client_id, request_uri, None, now).unwrap();
        let PrepareAuthorizeOutcome::Ready(view) = prepared else {
            panic!("expected SignIn authorize view");
        };
        assert_eq!(view.stage, AuthorizeViewStage::SignIn);
        let par_record =
            validate_authorize_csrf(store, client_id, request_uri, &view.csrf_token, now).unwrap();
        let transition = advance_authorize_to_consent(
            store,
            par_record,
            AuthenticatedAuthorizeSubject {
                did: did.to_owned(),
                handle: handle.to_owned(),
            },
            now,
        )
        .unwrap();
        let consent_par = validate_authorize_csrf(
            store,
            client_id,
            request_uri,
            &transition.view.csrf_token,
            now,
        )
        .unwrap();
        approve_authorize(
            store,
            admin_config,
            origin,
            &consent_par,
            Some(&transition.consent_cookie_token),
            now,
        )
        .unwrap()
    }

    #[test]
    fn full_service_lifecycle_code_exchange_refresh_and_revoke() {
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&meta, "did:plc:alice", "alice.test", origin);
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

        let redirect_url = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_out.request_uri,
            "did:plc:alice",
            "alice.test",
            now,
        );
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
            &admin_config,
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
            &admin_config,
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
            &admin_config,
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
            &admin_config,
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
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&meta, "did:plc:alice", "alice.test", origin);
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
        let redirect_url = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_out.request_uri,
            "did:plc:alice",
            "alice.test",
            now,
        );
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
            &admin_config,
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
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&meta, "did:plc:alice", "alice.test", origin);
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
            &admin_config,
            client_id,
            &par_out_1.request_uri,
            None,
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
        let redirect_url = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_out_2.request_uri,
            "did:plc:alice",
            "alice.test",
            now,
        );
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
            &admin_config,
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
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&meta, "did:plc:alice", "alice.test", origin);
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
            let wrong_auth_client = prepare_authorize(
                &store,
                &admin_config,
                other_client_id,
                &par_out.request_uri,
                None,
                now,
            )
            .unwrap_err();
            assert_eq!(wrong_auth_client.code, "invalid_request");

            let redir = complete_two_step_authorize(
                &store,
                &admin_config,
                origin,
                client_id,
                &par_out.request_uri,
                "did:plc:alice",
                "alice.test",
                now,
            );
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
            &admin_config,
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
            &admin_config,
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
            &admin_config,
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
            is_oauth_capability_active(meta.as_ref(), "did:plc:alice", &cap, now).unwrap(),
            Some(true)
        );
        assert_eq!(
            is_oauth_capability_active(meta.as_ref(), "did:plc:other", &cap, now).unwrap(),
            Some(false)
        );
        assert_eq!(
            is_oauth_capability_active(meta.as_ref(), "did:plc:alice", "bearer-hash", now).unwrap(),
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
            &admin_config,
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
            &admin_config,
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

    #[test]
    fn stored_par_without_stage_defaults_to_signin_and_consent_extends_ttl() {
        let legacy_json = json!({
            "request_uri": "urn:ietf:params:oauth:request_uri:legacy",
            "client_id": "http://localhost/",
            "redirect_uri": "http://127.0.0.1:9000/cb",
            "scope": "atproto",
            "state": null,
            "code_challenge": "challenge",
            "login_hint": null,
            "dpop_jkt": "jkt",
            "csrf_token": "csrf-1",
            "expires_at": 1_700_000_120u64,
        });
        let decoded: StoredParRequest = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(decoded.stage, AuthorizeStage::SignIn);

        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        seed_active_account(
            &meta,
            "did:plc:alice",
            "alice.test",
            "http://127.0.0.1:2583",
        );
        let now = 1_700_000_050;
        seed_stored_par(meta.as_ref(), &decoded);
        let transition = advance_authorize_to_consent(
            &store,
            decoded,
            AuthenticatedAuthorizeSubject {
                did: "did:plc:alice".to_owned(),
                handle: "alice.test".to_owned(),
            },
            now,
        )
        .unwrap();
        assert_ne!(transition.view.csrf_token, "csrf-1");

        let stored_bytes = meta
            .get_kv(
                TABLE_OAUTH_PAR_REQUESTS,
                "urn:ietf:params:oauth:request_uri:legacy",
            )
            .unwrap()
            .unwrap();
        let stored: StoredParRequest = serde_json::from_slice(&stored_bytes).unwrap();
        let expected_cap = 1_700_000_120 + CONSENT_TTL_SECS;
        assert_eq!(stored.expires_at, now + CONSENT_TTL_SECS);
        assert_eq!(stored.max_expires_at, expected_cap);
        assert!(matches!(stored.stage, AuthorizeStage::Consent { .. }));

        let double_advance = advance_authorize_to_consent(
            &store,
            stored.clone(),
            AuthenticatedAuthorizeSubject {
                did: "did:plc:alice".to_owned(),
                handle: "alice.test".to_owned(),
            },
            now,
        )
        .unwrap_err();
        assert_eq!(double_advance.status, 400);
        assert_eq!(double_advance.code, "invalid_request");

        let no_cookie_err = approve_authorize(
            &store,
            &admin_config,
            "http://127.0.0.1:2583",
            &stored,
            None,
            now,
        )
        .unwrap_err();
        assert_eq!(no_cookie_err.status, 400);
        assert_eq!(no_cookie_err.code, "invalid_request");

        let same_browser = prepare_authorize(
            &store,
            &admin_config,
            "http://localhost/",
            "urn:ietf:params:oauth:request_uri:legacy",
            Some(&transition.consent_cookie_token),
            now,
        )
        .unwrap();
        assert!(matches!(
            same_browser,
            PrepareAuthorizeOutcome::Ready(AuthorizeView {
                stage: AuthorizeViewStage::Consent { .. },
                ..
            })
        ));

        let other_browser = prepare_authorize(
            &store,
            &admin_config,
            "http://localhost/",
            "urn:ietf:params:oauth:request_uri:legacy",
            None,
            now,
        )
        .unwrap();
        assert_eq!(
            other_browser,
            PrepareAuthorizeOutcome::ConsentSessionMismatch {
                client_id: "http://localhost/".to_owned(),
            }
        );

        let still_stored: StoredParRequest = serde_json::from_slice(
            &meta
                .get_kv(
                    TABLE_OAUTH_PAR_REQUESTS,
                    "urn:ietf:params:oauth:request_uri:legacy",
                )
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(still_stored.csrf_token, transition.view.csrf_token);
        assert!(matches!(still_stored.stage, AuthorizeStage::Consent { .. }));

        let switched_bad_cookie =
            reset_authorize_to_signin(&store, still_stored.clone(), None, now).unwrap_err();
        assert_eq!(switched_bad_cookie.status, 400);

        let switched = reset_authorize_to_signin(
            &store,
            still_stored,
            Some(&transition.consent_cookie_token),
            now,
        )
        .unwrap();
        assert_eq!(switched.stage, AuthorizeViewStage::SignIn);

        let signin_par = validate_authorize_csrf(
            &store,
            "http://localhost/",
            "urn:ietf:params:oauth:request_uri:legacy",
            &switched.csrf_token,
            now + 250,
        )
        .unwrap();
        let switch_on_signin =
            reset_authorize_to_signin(&store, signin_par.clone(), None, now + 250).unwrap_err();
        assert_eq!(switch_on_signin.status, 400);

        let re_entered = advance_authorize_to_consent(
            &store,
            signin_par,
            AuthenticatedAuthorizeSubject {
                did: "did:plc:alice".to_owned(),
                handle: "alice.test".to_owned(),
            },
            now + 250,
        )
        .unwrap();
        let capped_par: StoredParRequest = serde_json::from_slice(
            &meta
                .get_kv(
                    TABLE_OAUTH_PAR_REQUESTS,
                    "urn:ietf:params:oauth:request_uri:legacy",
                )
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(capped_par.expires_at, expected_cap);
        let deny_no_cookie =
            deny_authorize(&store, "http://127.0.0.1:2583", &capped_par, None).unwrap_err();
        assert_eq!(deny_no_cookie.status, 400);
        let collected = collect_oauth_keys_for_did(meta.as_ref(), "did:plc:alice").unwrap();
        assert_eq!(
            collected.par_keys,
            vec!["urn:ietf:params:oauth:request_uri:legacy".to_owned()]
        );

        assert_ne!(re_entered.view.csrf_token, switched.csrf_token);
        let switched_again = reset_authorize_to_signin(
            &store,
            capped_par,
            Some(&re_entered.consent_cookie_token),
            now + 250,
        )
        .unwrap();
        let signin_again_par = validate_authorize_csrf(
            &store,
            "http://localhost/",
            "urn:ietf:params:oauth:request_uri:legacy",
            &switched_again.csrf_token,
            now + 350,
        )
        .unwrap();
        let re_entered_again = advance_authorize_to_consent(
            &store,
            signin_again_par,
            AuthenticatedAuthorizeSubject {
                did: "did:plc:alice".to_owned(),
                handle: "alice.test".to_owned(),
            },
            now + 350,
        )
        .unwrap();
        assert_ne!(re_entered_again.view.csrf_token, switched_again.csrf_token);
        let still_capped: StoredParRequest = serde_json::from_slice(
            &meta
                .get_kv(
                    TABLE_OAUTH_PAR_REQUESTS,
                    "urn:ietf:params:oauth:request_uri:legacy",
                )
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(still_capped.expires_at, expected_cap);
        let expired = prepare_authorize(
            &store,
            &admin_config,
            "http://localhost/",
            "urn:ietf:params:oauth:request_uri:legacy",
            None,
            expected_cap,
        )
        .unwrap_err();
        assert_eq!(expired.status, 400);
        assert_eq!(expired.code, "invalid_request");
    }

    #[test]
    fn exchange_code_and_refresh_token_reject_revoked_admin_did_and_consume_tokens() {
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let origin = "http://127.0.0.1:2583";
        let admin_did = "did:plc:adminuser00000000000000";
        seed_active_account(&meta, admin_did, "admin.test", origin);
        let admin_config =
            AdminSettings::new().admin_dids([neco_atproto_core::Did::new(admin_did).unwrap()]);
        let revoked_config = AdminSettings::new();

        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id = "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto+neco%3Apds.admin";
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();

        let nonce0 =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let par_proof_1 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-adm-par-1",
            Some(&nonce0),
            None,
        );
        let par_1 = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof_1),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto neco:pds.admin",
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
        let redir_1 = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_1.request_uri,
            admin_did,
            "admin.test",
            now,
        );
        let code_1 = Url::parse(&redir_1)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();

        let tok_proof_1 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-adm-tok-1",
            Some(&par_1.dpop_nonce),
            None,
        );
        let code_err = exchange_code(
            &store,
            &revoked_config,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&tok_proof_1),
                client_id,
                redirect_uri,
                code: &code_1,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(code_err.status, 400);
        assert_eq!(code_err.code, "invalid_grant");
        let nonce_after_code = code_err.dpop_nonce.expect("dpop-nonce on 400");
        assert!(meta.list_kv(TABLE_OAUTH_TOKENS).unwrap().is_empty());

        let par_proof_2 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-adm-par-2",
            Some(&nonce_after_code),
            None,
        );
        let par_2 = create_par(
            &store,
            &ParInput {
                pds_endpoint: origin,
                dpop_header: Some(&par_proof_2),
                response_type: "code",
                client_id,
                redirect_uri,
                scope: "atproto neco:pds.admin",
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
        let redir_2 = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_2.request_uri,
            admin_did,
            "admin.test",
            now,
        );
        let code_2 = Url::parse(&redir_2)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let tok_proof_2 = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-adm-tok-2",
            Some(&par_2.dpop_nonce),
            None,
        );
        let issued = exchange_code(
            &store,
            &admin_config,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&tok_proof_2),
                client_id,
                redirect_uri,
                code: &code_2,
                code_verifier: verifier,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap();
        assert_eq!(meta.list_kv(TABLE_OAUTH_TOKENS).unwrap().len(), 2);

        let ref_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-adm-ref-1",
            Some(&issued.dpop_nonce),
            None,
        );
        let ref_err = refresh_token(
            &store,
            &revoked_config,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&ref_proof),
                client_id,
                refresh_token: &issued.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(ref_err.status, 400);
        assert_eq!(ref_err.code, "invalid_grant");
        let nonce_after_ref = ref_err.dpop_nonce.expect("dpop-nonce on revoked refresh");
        assert!(meta.list_kv(TABLE_OAUTH_TOKENS).unwrap().is_empty());

        let replay_after_regrant_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-adm-ref-2",
            Some(&nonce_after_ref),
            None,
        );
        let replay_err = refresh_token(
            &store,
            &admin_config,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&replay_after_regrant_proof),
                client_id,
                refresh_token: &issued.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now,
            },
        )
        .unwrap_err();
        assert_eq!(replay_err.status, 400);
        assert_eq!(replay_err.code, "invalid_grant");
    }

    #[test]
    fn prepare_and_approve_authorize_delete_par_when_admin_or_account_revoked() {
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let origin = "http://127.0.0.1:2583";
        let admin_did = "did:plc:adminstep2revoke000000";
        seed_active_account(&meta, admin_did, "admin.test", origin);
        let revoked_config = AdminSettings::new();
        let now = 1_700_000_000;
        let secret = neco_p256::SecretKey::generate().unwrap();
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id = "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto+neco%3Apds.admin";
        let challenge = sha256_base64url(
            "test",
            b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~",
        )
        .unwrap();
        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();

        let make_consent_par = |jti: &str, dpop_nonce: &str| -> (String, String, String, String) {
            let proof = sign_dpop(
                &secret,
                "POST",
                "http://127.0.0.1:2583/oauth/par",
                now,
                jti,
                Some(dpop_nonce),
                None,
            );
            let out = create_par(
                &store,
                &ParInput {
                    pds_endpoint: origin,
                    dpop_header: Some(&proof),
                    response_type: "code",
                    client_id,
                    redirect_uri,
                    scope: "atproto neco:pds.admin",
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
            let PrepareAuthorizeOutcome::Ready(view) = prepare_authorize(
                &store,
                &revoked_config,
                client_id,
                &out.request_uri,
                None,
                now,
            )
            .unwrap() else {
                panic!("expected SignIn view");
            };
            let par =
                validate_authorize_csrf(&store, client_id, &out.request_uri, &view.csrf_token, now)
                    .unwrap();
            let tr = advance_authorize_to_consent(
                &store,
                par,
                AuthenticatedAuthorizeSubject {
                    did: admin_did.to_owned(),
                    handle: "admin.test".to_owned(),
                },
                now,
            )
            .unwrap();
            (
                out.request_uri,
                tr.view.csrf_token,
                tr.consent_cookie_token,
                out.dpop_nonce,
            )
        };

        let (req_1, _csrf_1, cookie_1, nonce_1) = make_consent_par("jti-prep-rev-1", &nonce);
        let prep_err = prepare_authorize(
            &store,
            &revoked_config,
            client_id,
            &req_1,
            Some(&cookie_1),
            now,
        )
        .unwrap_err();
        assert_eq!(prep_err.status, 403);
        assert_eq!(prep_err.code, "access_denied");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &req_1)
            .unwrap()
            .is_none());

        let (req_2, csrf_2, cookie_2, _nonce_2) = make_consent_par("jti-prep-rev-2", &nonce_1);
        let par_2 = validate_authorize_csrf(&store, client_id, &req_2, &csrf_2, now).unwrap();
        let approve_err = approve_authorize(
            &store,
            &revoked_config,
            origin,
            &par_2,
            Some(&cookie_2),
            now,
        )
        .unwrap_err();
        assert_eq!(approve_err.status, 403);
        assert_eq!(approve_err.code, "access_denied");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &req_2)
            .unwrap()
            .is_none());
    }

    fn seed_account_with_status(
        store: &dyn PdsMetadataWrite,
        did: &str,
        handle: &str,
        origin: &str,
        active: bool,
        status: Option<&str>,
        credentials_revoked: bool,
    ) {
        let did_val = neco_atproto_core::Did::new(did).unwrap();
        let mut declaration =
            crate::account_lifecycle::AccountDeclaration::initial(did_val.clone(), origin).unwrap();
        if credentials_revoked {
            declaration.deleted_at = Some("2026-07-17T00:00:00Z".to_owned());
        } else if !active {
            match status {
                Some("suspended") => declaration.suspended = true,
                Some("takendown") => declaration.takedown = Some("td-seed".to_owned()),
                Some("deactivated") => {
                    declaration.deactivation = Some(crate::account_lifecycle::Deactivation {
                        at: "2026-07-17T00:00:00Z".to_owned(),
                        delete_after: None,
                    });
                }
                _ => {}
            }
        }
        let (derived_active, derived_status) =
            crate::account_lifecycle::derive_status(&declaration);
        let preserved = derived_status.map(crate::account::PreservedAccountStatus::Known);
        declaration.receipt = crate::account::AccountObservationReceipt::new(
            &did_val,
            origin,
            2,
            derived_active,
            preserved.as_ref(),
        )
        .unwrap();
        declaration.lifecycle_revision = 2;
        let bytes = serde_json::to_vec(&json!({
            "did": did,
            "handle": handle,
            "passwordHash": "test-hash",
            "indexedAt": "2026-07-17T00:00:00Z",
            "hosted": true,
            "stateDeclaration": declaration,
        }))
        .unwrap();
        store.put_kv(TABLE_ACCOUNTS, did, &bytes).unwrap();
    }

    fn seed_stored_par(store: &dyn PdsMetadataWrite, par: &StoredParRequest) -> Vec<u8> {
        let bytes = serde_json::to_vec(par).unwrap();
        store
            .put_kv(TABLE_OAUTH_PAR_REQUESTS, &par.request_uri, &bytes)
            .unwrap();
        bytes
    }

    #[test]
    fn prepare_and_approve_authorize_return_401_and_delete_par_when_account_unavailable() {
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        let now = 1_700_000_000;
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let cookie_token = "consent-cookie-token-unavailable";
        let tx_hash = sha256_base64url("test", cookie_token.as_bytes()).unwrap();

        let cases = [
            (
                "did:plc:suspendeduser0000000000",
                false,
                Some("suspended"),
                false,
            ),
            ("did:plc:revokedcreds00000000000", true, None, true),
        ];

        for (index, (did, active, status, credentials_revoked)) in cases.into_iter().enumerate() {
            seed_account_with_status(
                meta.as_ref(),
                did,
                "user.test",
                origin,
                active,
                status,
                credentials_revoked,
            );
            let prepare_uri = format!("urn:ietf:params:oauth:request_uri:unavail-prep-{index}");
            let prepare_par = StoredParRequest {
                request_uri: prepare_uri.clone(),
                client_id: client_id.to_owned(),
                redirect_uri: redirect_uri.to_owned(),
                scope: "atproto".to_owned(),
                state: Some("st-1".to_owned()),
                code_challenge: "challenge-token".to_owned(),
                login_hint: None,
                dpop_jkt: "jkt-1".to_owned(),
                csrf_token: "csrf-prep".to_owned(),
                expires_at: now + CONSENT_TTL_SECS,
                max_expires_at: now + PAR_TTL_SECS + CONSENT_TTL_SECS,
                stage: AuthorizeStage::Consent {
                    subject: AuthenticatedAuthorizeSubject {
                        did: did.to_owned(),
                        handle: "user.test".to_owned(),
                    },
                    tx_hash: tx_hash.clone(),
                },
            };
            seed_stored_par(meta.as_ref(), &prepare_par);

            let prep_err = prepare_authorize(
                &store,
                &admin_config,
                client_id,
                &prepare_uri,
                Some(cookie_token),
                now,
            )
            .unwrap_err();
            assert_eq!(prep_err.status, 401);
            assert_eq!(prep_err.code, "access_denied");
            assert!(meta
                .get_kv(TABLE_OAUTH_PAR_REQUESTS, &prepare_uri)
                .unwrap()
                .is_none());

            let approve_uri = format!("urn:ietf:params:oauth:request_uri:unavail-appr-{index}");
            let approve_par = StoredParRequest {
                request_uri: approve_uri.clone(),
                ..prepare_par
            };
            seed_stored_par(meta.as_ref(), &approve_par);

            let approve_err = approve_authorize(
                &store,
                &admin_config,
                origin,
                &approve_par,
                Some(cookie_token),
                now,
            )
            .unwrap_err();
            assert_eq!(approve_err.status, 401);
            assert_eq!(approve_err.code, "access_denied");
            assert!(meta
                .get_kv(TABLE_OAUTH_PAR_REQUESTS, &approve_uri)
                .unwrap()
                .is_none());
            assert!(meta.list_kv(TABLE_OAUTH_AUTH_CODES).unwrap().is_empty());
        }

        let missing_uri = "urn:ietf:params:oauth:request_uri:unavail-missing".to_owned();
        let missing_par = StoredParRequest {
            request_uri: missing_uri.clone(),
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            scope: "atproto".to_owned(),
            state: None,
            code_challenge: "challenge-token".to_owned(),
            login_hint: None,
            dpop_jkt: "jkt-1".to_owned(),
            csrf_token: "csrf-missing".to_owned(),
            expires_at: now + CONSENT_TTL_SECS,
            max_expires_at: now + PAR_TTL_SECS + CONSENT_TTL_SECS,
            stage: AuthorizeStage::Consent {
                subject: AuthenticatedAuthorizeSubject {
                    did: "did:plc:absentaccount0000000000".to_owned(),
                    handle: "absent.test".to_owned(),
                },
                tx_hash,
            },
        };
        seed_stored_par(meta.as_ref(), &missing_par);
        let missing_err = prepare_authorize(
            &store,
            &admin_config,
            client_id,
            &missing_uri,
            Some(cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(missing_err.status, 401);
        assert_eq!(missing_err.code, "access_denied");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &missing_uri)
            .unwrap()
            .is_none());
    }

    #[test]
    fn approve_and_deny_authorize_preserve_par_when_stored_redirect_uri_is_invalid() {
        use std::error::Error;

        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        let did = "did:plc:alice";
        seed_active_account(&meta, did, "alice.test", origin);
        let now = 1_700_000_000;
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let cookie_token = "consent-cookie-invalid-redirect";
        let tx_hash = sha256_base64url("test", cookie_token.as_bytes()).unwrap();

        let consent_par = StoredParRequest {
            request_uri: "urn:ietf:params:oauth:request_uri:bad-redirect-consent".to_owned(),
            client_id: client_id.to_owned(),
            redirect_uri: "://not a valid redirect uri".to_owned(),
            scope: "atproto".to_owned(),
            state: Some("state-bad".to_owned()),
            code_challenge: "challenge-token".to_owned(),
            login_hint: None,
            dpop_jkt: "jkt-bad".to_owned(),
            csrf_token: "csrf-bad".to_owned(),
            expires_at: now + CONSENT_TTL_SECS,
            max_expires_at: now + PAR_TTL_SECS + CONSENT_TTL_SECS,
            stage: AuthorizeStage::Consent {
                subject: AuthenticatedAuthorizeSubject {
                    did: did.to_owned(),
                    handle: "alice.test".to_owned(),
                },
                tx_hash,
            },
        };
        let consent_bytes = seed_stored_par(meta.as_ref(), &consent_par);

        let approve_err = approve_authorize(
            &store,
            &admin_config,
            origin,
            &consent_par,
            Some(cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(approve_err.status, 500);
        assert_eq!(approve_err.code, "server_error");
        assert!(approve_err.source().is_some());
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &consent_par.request_uri)
                .unwrap(),
            Some(consent_bytes.clone())
        );
        assert!(meta.list_kv(TABLE_OAUTH_AUTH_CODES).unwrap().is_empty());

        let deny_consent_err =
            deny_authorize(&store, origin, &consent_par, Some(cookie_token)).unwrap_err();
        assert_eq!(deny_consent_err.status, 500);
        assert_eq!(deny_consent_err.code, "server_error");
        assert!(deny_consent_err.source().is_some());
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &consent_par.request_uri)
                .unwrap(),
            Some(consent_bytes)
        );

        let signin_par = StoredParRequest {
            request_uri: "urn:ietf:params:oauth:request_uri:bad-redirect-signin".to_owned(),
            stage: AuthorizeStage::SignIn,
            ..consent_par
        };
        let signin_bytes = seed_stored_par(meta.as_ref(), &signin_par);

        let deny_signin_err = deny_authorize(&store, origin, &signin_par, None).unwrap_err();
        assert_eq!(deny_signin_err.status, 500);
        assert_eq!(deny_signin_err.code, "server_error");
        assert!(deny_signin_err.source().is_some());
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &signin_par.request_uri)
                .unwrap(),
            Some(signin_bytes)
        );
    }

    mod fault {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::persistent_state::DurableEvent;
        use crate::storage_ports::{
            MemoryMetadataStore, MetadataBatchOp, MetadataTableStats, PdsMetadataRead,
            PdsMetadataWrite, StorageError, StorageErrorKind, StorageReadMetrics,
            TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
        };

        pub(super) struct FaultInjectingMetadataStore {
            pub(super) inner: MemoryMetadataStore,
            pub(super) fail_delete_kv_par: AtomicBool,
            pub(super) fail_apply_batch: AtomicBool,
        }

        impl FaultInjectingMetadataStore {
            pub(super) fn new() -> Self {
                Self {
                    inner: MemoryMetadataStore::new(),
                    fail_delete_kv_par: AtomicBool::new(false),
                    fail_apply_batch: AtomicBool::new(false),
                }
            }
        }

        impl PdsMetadataRead for FaultInjectingMetadataStore {
            fn schema_version(&self) -> Result<u32, StorageError> {
                self.inner.schema_version()
            }

            fn event_generation_identity(&self) -> Result<String, StorageError> {
                self.inner.event_generation_identity()
            }

            fn get_kv(
                &self,
                table: &'static str,
                key: &str,
            ) -> Result<Option<Vec<u8>>, StorageError> {
                self.inner.get_kv(table, key)
            }

            fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
                self.inner.list_kv(table)
            }

            fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError> {
                self.inner.resolve_handle(handle)
            }

            fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError> {
                self.inner.list_session_hashes_for_did(did)
            }

            fn lookup_event_seq_by_identity(
                &self,
                identity: &str,
            ) -> Result<Option<u64>, StorageError> {
                self.inner.lookup_event_seq_by_identity(identity)
            }

            fn read_metrics(&self) -> StorageReadMetrics {
                self.inner.read_metrics()
            }

            fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError> {
                self.inner.inspect_stats()
            }

            fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, StorageError> {
                self.inner.get_event_by_seq(seq)
            }

            fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, StorageError> {
                self.inner.find_event(identity)
            }

            fn list_events_since(
                &self,
                after_seq: u64,
                limit: usize,
            ) -> Result<Vec<DurableEvent>, StorageError> {
                self.inner.list_events_since(after_seq, limit)
            }

            fn all_events(&self) -> Result<Vec<DurableEvent>, StorageError> {
                self.inner.all_events()
            }

            fn last_seq(&self) -> Result<u64, StorageError> {
                self.inner.last_seq()
            }

            fn event_read_count(&self) -> u64 {
                self.inner.event_read_count()
            }
        }

        impl PdsMetadataWrite for FaultInjectingMetadataStore {
            fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
                self.inner.set_event_generation_identity(identity)
            }

            fn put_kv(
                &self,
                table: &'static str,
                key: &str,
                value: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.put_kv(table, key, value)
            }

            fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError> {
                if table == TABLE_OAUTH_PAR_REQUESTS
                    && self.fail_delete_kv_par.load(Ordering::SeqCst)
                {
                    return Err(StorageError::new(
                        "delete_kv",
                        key,
                        StorageErrorKind::Database,
                        "injected expired PAR delete failure",
                    ));
                }
                self.inner.delete_kv(table, key)
            }

            fn put_account_with_handle(
                &self,
                did: &str,
                handle: &str,
                account_bytes: &[u8],
            ) -> Result<(), StorageError> {
                self.inner
                    .put_account_with_handle(did, handle, account_bytes)
            }

            fn delete_account_with_handle(
                &self,
                did: &str,
                handle: &str,
            ) -> Result<(), StorageError> {
                self.inner.delete_account_with_handle(did, handle)
            }

            fn put_session_for_did(
                &self,
                did: &str,
                token_hash: &str,
                session_bytes: &[u8],
            ) -> Result<(), StorageError> {
                self.inner
                    .put_session_for_did(did, token_hash, session_bytes)
            }

            fn delete_session(&self, token_hash: &str) -> Result<(), StorageError> {
                self.inner.delete_session(token_hash)
            }

            fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError> {
                self.inner.delete_sessions_for_did(did)
            }

            fn put_event_identity_index(
                &self,
                identity: &str,
                seq: u64,
            ) -> Result<(), StorageError> {
                self.inner.put_event_identity_index(identity, seq)
            }

            fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
                if self.fail_delete_kv_par.load(Ordering::SeqCst) {
                    for op in ops {
                        if let MetadataBatchOp::Delete { table, key } = op {
                            if *table == TABLE_OAUTH_PAR_REQUESTS {
                                return Err(StorageError::new(
                                    "delete_kv",
                                    key.clone(),
                                    StorageErrorKind::Database,
                                    "injected expired PAR delete failure",
                                ));
                            }
                        }
                    }
                }
                if self.fail_apply_batch.load(Ordering::SeqCst) {
                    return Err(StorageError::new(
                        "apply_batch",
                        TABLE_OAUTH_TOKENS,
                        StorageErrorKind::Database,
                        "injected expired refresh batch delete failure",
                    ));
                }
                self.inner.apply_batch(ops)
            }
        }
    }

    use fault::FaultInjectingMetadataStore;

    #[test]
    fn expired_par_and_refresh_token_cleanup_propagate_storage_errors() {
        use std::sync::atomic::Ordering;

        let fault_store = Arc::new(FaultInjectingMetadataStore::new());
        let store = PdsStoreAdapter::from_parts(
            Arc::clone(&fault_store) as Arc<dyn crate::storage_ports::PdsMetadataWrite>,
            Arc::new(MemoryBlobStore::new()),
            SharedBlockStore::in_memory(),
        )
        .expect("from_parts");
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        let now = 1_700_000_000;
        seed_active_account(&fault_store.inner, "did:plc:alice", "alice.test", origin);
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";

        let expired_par = StoredParRequest {
            request_uri: "urn:ietf:params:oauth:request_uri:expired-fault".to_owned(),
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            scope: "atproto".to_owned(),
            state: None,
            code_challenge: "challenge-token".to_owned(),
            login_hint: None,
            dpop_jkt: "jkt-exp".to_owned(),
            csrf_token: "csrf-exp".to_owned(),
            expires_at: now,
            max_expires_at: now + CONSENT_TTL_SECS,
            stage: AuthorizeStage::SignIn,
        };
        let expired_par_bytes = seed_stored_par(fault_store.as_ref(), &expired_par);

        fault_store.fail_delete_kv_par.store(true, Ordering::SeqCst);
        let par_err = prepare_authorize(
            &store,
            &admin_config,
            client_id,
            &expired_par.request_uri,
            None,
            now,
        )
        .unwrap_err();
        assert_eq!(par_err.status, 500);
        assert_eq!(par_err.code, "server_error");
        assert_eq!(par_err.operation, "prepare_authorize");
        assert!(par_err.dpop_nonce.is_none());
        let par_source = find_storage_error(&par_err)
            .expect("expired PAR storage error must preserve StorageError in source chain");
        assert!(par_source
            .to_string()
            .contains("injected expired PAR delete failure"));

        let csrf_err = validate_authorize_csrf(
            &store,
            client_id,
            &expired_par.request_uri,
            &expired_par.csrf_token,
            now,
        )
        .unwrap_err();
        assert_eq!(csrf_err.status, 500);
        assert_eq!(csrf_err.code, "server_error");
        assert_eq!(csrf_err.operation, "validate_authorize_csrf");
        assert!(find_storage_error(&csrf_err).is_some());
        assert_eq!(
            fault_store
                .get_kv(TABLE_OAUTH_PAR_REQUESTS, &expired_par.request_uri)
                .unwrap(),
            Some(expired_par_bytes)
        );
        fault_store
            .fail_delete_kv_par
            .store(false, Ordering::SeqCst);

        let secret = neco_p256::SecretKey::generate().unwrap();
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();
        let nonce = issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, now).unwrap();
        let par_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/par",
            now,
            "jti-exp-par-1",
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
        let redirect_url = complete_two_step_authorize(
            &store,
            &admin_config,
            origin,
            client_id,
            &par_out.request_uri,
            "did:plc:alice",
            "alice.test",
            now,
        );
        let code = Url::parse(&redirect_url)
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        let tok_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            now,
            "jti-exp-tok-1",
            Some(&par_out.dpop_nonce),
            None,
        );
        let issued = exchange_code(
            &store,
            &admin_config,
            &ExchangeCodeInput {
                pds_endpoint: origin,
                dpop_header: Some(&tok_proof),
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
        assert_eq!(fault_store.list_kv(TABLE_OAUTH_TOKENS).unwrap().len(), 2);

        let expired_now = now + REFRESH_TOKEN_TTL_SECS;
        let fresh_nonce =
            issue_dpop_nonce(&store, DpopNonceNamespace::AuthorizationServer, expired_now).unwrap();
        let ref_proof = sign_dpop(
            &secret,
            "POST",
            "http://127.0.0.1:2583/oauth/token",
            expired_now,
            "jti-exp-ref-1",
            Some(&fresh_nonce),
            None,
        );
        fault_store.fail_apply_batch.store(true, Ordering::SeqCst);
        let ref_err = refresh_token(
            &store,
            &admin_config,
            &RefreshTokenInput {
                pds_endpoint: origin,
                dpop_header: Some(&ref_proof),
                client_id,
                refresh_token: &issued.refresh_token,
                client_assertion_type: None,
                client_assertion: None,
                now: expired_now,
            },
        )
        .unwrap_err();
        assert_eq!(ref_err.status, 500);
        assert_eq!(ref_err.code, "server_error");
        assert_eq!(ref_err.operation, "refresh_token");
        assert!(ref_err
            .dpop_nonce
            .as_deref()
            .is_some_and(|value| !value.is_empty()));
        let ref_source = find_storage_error(&ref_err)
            .expect("expired refresh storage error must preserve StorageError in source chain");
        assert!(ref_source
            .to_string()
            .contains("injected expired refresh batch delete failure"));
        assert_eq!(fault_store.list_kv(TABLE_OAUTH_TOKENS).unwrap().len(), 2);
    }

    #[test]
    fn par_stage_transitions_and_approval_reject_consumed_expired_or_stale_state() {
        let meta = Arc::new(MemoryMetadataStore::new());
        let store = adapter_from_memory(Arc::clone(&meta));
        let admin_config = AdminSettings::new();
        let origin = "http://127.0.0.1:2583";
        seed_active_account(&meta, "did:plc:alice", "alice.test", origin);
        let now = 1_700_000_000;
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcb&scope=atproto";
        let redirect_uri = "http://127.0.0.1:9000/cb";
        let subject = AuthenticatedAuthorizeSubject {
            did: "did:plc:alice".to_owned(),
            handle: "alice.test".to_owned(),
        };

        let absent_signin_par = StoredParRequest {
            request_uri: "urn:ietf:params:oauth:request_uri:absent-signin".to_owned(),
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            scope: "atproto".to_owned(),
            state: None,
            code_challenge: "challenge-token".to_owned(),
            login_hint: None,
            dpop_jkt: "jkt-1".to_owned(),
            csrf_token: "csrf-absent".to_owned(),
            expires_at: now + PAR_TTL_SECS,
            max_expires_at: now + PAR_TTL_SECS + CONSENT_TTL_SECS,
            stage: AuthorizeStage::SignIn,
        };
        let err_absent =
            advance_authorize_to_consent(&store, absent_signin_par.clone(), subject.clone(), now)
                .unwrap_err();
        assert_eq!(err_absent.status, 400);
        assert_eq!(err_absent.code, "invalid_request");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &absent_signin_par.request_uri)
            .unwrap()
            .is_none());

        let stale_signin_uri = "urn:ietf:params:oauth:request_uri:stale-signin".to_owned();
        let stale_signin_par = StoredParRequest {
            request_uri: stale_signin_uri.clone(),
            ..absent_signin_par.clone()
        };
        seed_stored_par(meta.as_ref(), &stale_signin_par);
        let first_transition =
            advance_authorize_to_consent(&store, stale_signin_par.clone(), subject.clone(), now)
                .unwrap();
        let stored_consent_bytes = meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &stale_signin_uri)
            .unwrap()
            .unwrap();
        let stored_consent: StoredParRequest =
            serde_json::from_slice(&stored_consent_bytes).unwrap();
        let stale_advance_err =
            advance_authorize_to_consent(&store, stale_signin_par, subject.clone(), now)
                .unwrap_err();
        assert_eq!(stale_advance_err.status, 400);
        assert_eq!(stale_advance_err.code, "invalid_request");
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &stale_signin_uri)
                .unwrap(),
            Some(stored_consent_bytes.clone())
        );

        let expired_reset_err = reset_authorize_to_signin(
            &store,
            stored_consent.clone(),
            Some(&first_transition.consent_cookie_token),
            stored_consent.expires_at,
        )
        .unwrap_err();
        assert_eq!(expired_reset_err.status, 400);
        assert_eq!(expired_reset_err.code, "invalid_request");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &stale_signin_uri)
            .unwrap()
            .is_none());

        let reset_absent_err = reset_authorize_to_signin(
            &store,
            stored_consent.clone(),
            Some(&first_transition.consent_cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(reset_absent_err.status, 400);
        assert_eq!(reset_absent_err.code, "invalid_request");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &stale_signin_uri)
            .unwrap()
            .is_none());

        let mismatch_uri = "urn:ietf:params:oauth:request_uri:tx-mismatch".to_owned();
        let initial_par = StoredParRequest {
            request_uri: mismatch_uri.clone(),
            ..absent_signin_par
        };
        seed_stored_par(meta.as_ref(), &initial_par);
        let consent_a =
            advance_authorize_to_consent(&store, initial_par, subject.clone(), now).unwrap();
        let par_a: StoredParRequest = serde_json::from_slice(
            &meta
                .get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        reset_authorize_to_signin(
            &store,
            par_a.clone(),
            Some(&consent_a.consent_cookie_token),
            now,
        )
        .unwrap();

        let reset_while_signin_err = reset_authorize_to_signin(
            &store,
            par_a.clone(),
            Some(&consent_a.consent_cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(reset_while_signin_err.status, 400);
        assert_eq!(reset_while_signin_err.code, "invalid_request");

        let approve_while_signin_err = approve_authorize(
            &store,
            &admin_config,
            origin,
            &par_a,
            Some(&consent_a.consent_cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(approve_while_signin_err.status, 400);
        assert_eq!(approve_while_signin_err.code, "invalid_request");

        let par_signin_now: StoredParRequest = serde_json::from_slice(
            &meta
                .get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let consent_b = advance_authorize_to_consent(&store, par_signin_now, subject, now).unwrap();
        let par_b_bytes = meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
            .unwrap()
            .unwrap();
        let par_b: StoredParRequest = serde_json::from_slice(&par_b_bytes).unwrap();

        let reset_old_tx_err = reset_authorize_to_signin(
            &store,
            par_a.clone(),
            Some(&consent_a.consent_cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(reset_old_tx_err.status, 400);
        assert_eq!(reset_old_tx_err.code, "invalid_request");
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
                .unwrap(),
            Some(par_b_bytes.clone())
        );

        let approve_old_tx_err = approve_authorize(
            &store,
            &admin_config,
            origin,
            &par_a,
            Some(&consent_a.consent_cookie_token),
            now,
        )
        .unwrap_err();
        assert_eq!(approve_old_tx_err.status, 400);
        assert_eq!(approve_old_tx_err.code, "invalid_request");
        assert_eq!(
            meta.get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
                .unwrap(),
            Some(par_b_bytes)
        );

        let approve_expired_err = approve_authorize(
            &store,
            &admin_config,
            origin,
            &par_b,
            Some(&consent_b.consent_cookie_token),
            par_b.expires_at,
        )
        .unwrap_err();
        assert_eq!(approve_expired_err.status, 400);
        assert_eq!(approve_expired_err.code, "invalid_request");
        assert!(meta
            .get_kv(TABLE_OAUTH_PAR_REQUESTS, &mismatch_uri)
            .unwrap()
            .is_none());
    }
}
