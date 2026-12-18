// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::Did;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::http_host::{
    http::{HeaderMap, StatusCode},
    Response,
};

use super::handlers::{auth_required_response, error_response};
use super::{scope_includes_admin, AdminConfig};

const ADMIN_USERNAME: &[u8] = b"admin";
const ADMIN_BASIC_AUTH_DOMAIN: &str = "neco-atproto-pds-admin-basic-auth";

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    core::hint::black_box(diff) == 0
}

pub(crate) fn header_case_insensitive<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn decode_basic_credentials(encoded: &str) -> Result<String, ServerFailure> {
    let decoded = neco_base64::decode(encoded).map_err(|err| {
        ServerFailure::new("decode_basic_credentials", "invalid basic auth base64").with_source(err)
    })?;
    String::from_utf8(decoded).map_err(|err| {
        ServerFailure::new("decode_basic_credentials", "invalid basic auth UTF-8").with_source(err)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthFailure;

pub(crate) fn require_admin_basic(
    authorization: Option<&str>,
    password: Option<&str>,
) -> Result<(), AuthFailure> {
    let Some(expected_password) = password.filter(|p| !p.is_empty()) else {
        return Err(AuthFailure);
    };
    let Some(raw_header) = authorization else {
        return Err(AuthFailure);
    };
    if !raw_header
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        return Err(AuthFailure);
    }
    let Some(encoded) = raw_header.get(6..) else {
        return Err(AuthFailure);
    };
    if encoded.is_empty() {
        return Err(AuthFailure);
    }
    let credentials = match decode_basic_credentials(encoded) {
        Ok(credentials) => credentials,
        Err(_failure) => return Err(AuthFailure),
    };
    let Some((username, supplied_password)) = credentials.split_once(':') else {
        return Err(AuthFailure);
    };
    let user_ok = constant_time_eq(username.as_bytes(), ADMIN_USERNAME);
    let pass_ok = constant_time_eq(supplied_password.as_bytes(), expected_password.as_bytes());
    if user_ok && pass_ok {
        Ok(())
    } else {
        Err(AuthFailure)
    }
}

pub(crate) fn admin_actor_identity(
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String, ServerFailure> {
    let body_digest = crate::content_hash::sha256_hex(body).map_err(|err| {
        ServerFailure::new("admin_actor_identity", "request body digest failed").with_source(err)
    })?;
    let payload = format!("{ADMIN_BASIC_AUTH_DOMAIN}\u{1f}{method}\u{1f}{path}\u{1f}{body_digest}");
    crate::content_hash::sha256_hex(payload.as_bytes()).map_err(|err| {
        ServerFailure::new("admin_actor_identity", "admin actor identity digest failed")
            .with_source(err)
    })
}

pub(crate) enum AdminActor {
    Basic {
        identity: String,
    },
    OAuthDpop {
        did: Did,
        client_id: String,
        scope: String,
        access_token: String,
        dpop_nonce: String,
    },
}

impl AdminActor {
    pub(crate) fn dpop_nonce(&self) -> Option<&str> {
        match self {
            Self::Basic { .. } => None,
            Self::OAuthDpop { dpop_nonce, .. } => Some(dpop_nonce.as_str()),
        }
    }

    pub(crate) fn capability_identity(&self) -> Result<String, Response> {
        match self {
            Self::Basic { identity } => Ok(identity.clone()),
            Self::OAuthDpop { access_token, .. } => {
                crate::oauth::service::oauth_capability_identity(access_token)
                    .map_err(|err| crate::oauth::http::oauth_error_response(&err))
            }
        }
    }
}

pub(crate) fn attach_optional_dpop_nonce(response: Response, nonce: Option<&str>) -> Response {
    match nonce {
        Some(nonce) => crate::oauth::http::attach_header(response, "dpop-nonce", nonce),
        None => response,
    }
}

fn dpop_auth_required_response(core: &crate::core::PdsCore, message: &str) -> Response {
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return crate::oauth::http::oauth_error_response(
                &crate::oauth::OAuthAsError::new(
                    500,
                    "server_error",
                    "dpop_auth_required_response",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let nonce = match crate::oauth::dpop::issue_dpop_nonce(
        &core.store,
        crate::oauth::dpop::DpopNonceNamespace::ResourceServer,
        now,
    ) {
        Ok(nonce) => nonce,
        Err(err) => return crate::oauth::http::oauth_error_response(&err),
    };
    let mut resp = error_response(StatusCode::UNAUTHORIZED, "AuthenticationRequired", message);
    resp = crate::oauth::http::attach_header(resp, "cache-control", "no-store");
    resp = crate::oauth::http::attach_header(resp, "pragma", "no-cache");
    resp = crate::oauth::http::attach_header(resp, "dpop-nonce", &nonce);
    crate::oauth::http::attach_header(resp, "www-authenticate", "DPoP error=\"invalid_token\"")
}

fn authorize_admin_actor(actor: &AdminActor, config: &AdminConfig) -> Result<(), Response> {
    let AdminActor::OAuthDpop {
        did,
        client_id,
        scope,
        dpop_nonce,
        ..
    } = actor
    else {
        return Ok(());
    };
    if client_id.is_empty() {
        return Err(crate::oauth::http::oauth_error_response(
            &crate::oauth::OAuthAsError::new(
                500,
                "server_error",
                "authenticate_admin_request",
                "verified OAuth token is missing client_id",
            )
            .with_dpop_nonce(dpop_nonce.clone()),
        ));
    }
    if !scope_includes_admin(scope) {
        let mut resp = error_response(
            StatusCode::from_u16(403),
            "insufficient_scope",
            "neco:pds.admin scope is required",
        );
        resp = crate::oauth::http::attach_header(resp, "cache-control", "no-store");
        resp = crate::oauth::http::attach_header(resp, "pragma", "no-cache");
        resp = crate::oauth::http::attach_header(resp, "dpop-nonce", dpop_nonce);
        resp = crate::oauth::http::attach_header(
            resp,
            "www-authenticate",
            "DPoP error=\"insufficient_scope\", scope=\"neco:pds.admin\"",
        );
        return Err(resp);
    }
    if !config.is_admin_did(did) {
        let mut resp = error_response(
            StatusCode::from_u16(403),
            "AdminAuthorizationRequired",
            "account is not authorized for PDS administration",
        );
        resp = crate::oauth::http::attach_header(resp, "cache-control", "no-store");
        resp = crate::oauth::http::attach_header(resp, "pragma", "no-cache");
        resp = crate::oauth::http::attach_header(resp, "dpop-nonce", dpop_nonce);
        return Err(resp);
    }
    Ok(())
}

pub(crate) fn authenticate_admin_request(
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    core: &crate::core::PdsCore,
) -> Result<AdminActor, Response> {
    let Some(raw_header) = header_case_insensitive(headers, "authorization") else {
        return Err(auth_required_response());
    };
    if raw_header
        .get(..6)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic "))
    {
        if let Err(AuthFailure) =
            require_admin_basic(Some(raw_header), core.admin_config.password.as_deref())
        {
            return Err(auth_required_response());
        }
        let identity = admin_actor_identity(method, path, body)
            .map_err(super::handlers::internal_server_failure_response)?;
        return Ok(AdminActor::Basic { identity });
    }
    if raw_header.eq_ignore_ascii_case("dpop")
        || raw_header
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dpop "))
    {
        if core.admin_config.admin_dids.is_empty() {
            return Err(dpop_auth_required_response(
                core,
                "DPoP admin authentication is not configured",
            ));
        }
        let access_token = match raw_header.get(5..) {
            Some(token) => token.trim(),
            None => "",
        };
        if access_token.is_empty() {
            return Err(dpop_auth_required_response(
                core,
                "DPoP access token is required",
            ));
        }
        let dpop_proof = header_case_insensitive(headers, "dpop");
        let expected_url = format!(
            "{}{}",
            crate::oauth::metadata::normalize_issuer_origin(&core.pds_endpoint),
            path
        );
        let now = crate::api::pds_current_timestamp().map_err(|err| {
            crate::oauth::http::oauth_error_response(
                &crate::oauth::OAuthAsError::new(
                    500,
                    "server_error",
                    "authenticate_admin_request",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            )
        })?;
        let verified = crate::oauth::service::authenticate_dpop_access_token(
            &core.store,
            access_token,
            dpop_proof,
            method,
            &expected_url,
            now,
        )
        .map_err(|err| crate::oauth::http::oauth_error_response(&err))?;
        let did = Did::new(&verified.did).map_err(|err| {
            crate::oauth::http::oauth_error_response(
                &crate::oauth::OAuthAsError::new(
                    500,
                    "server_error",
                    "authenticate_admin_request",
                    "verified OAuth token contains invalid DID",
                )
                .with_source(err)
                .with_dpop_nonce(verified.dpop_nonce.clone()),
            )
        })?;
        let actor = AdminActor::OAuthDpop {
            did,
            client_id: verified.client_id,
            scope: verified.scope,
            access_token: access_token.to_owned(),
            dpop_nonce: verified.dpop_nonce,
        };
        authorize_admin_actor(&actor, &core.admin_config)?;
        return Ok(actor);
    }
    Err(auth_required_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_header_value(user: &str, pass: &str) -> String {
        let encoded = neco_base64::encode(format!("{user}:{pass}").as_bytes());
        format!("Basic {encoded}")
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn require_admin_basic_fails_closed_when_unconfigured_or_invalid() {
        assert!(require_admin_basic(Some(&basic_header_value("admin", "pw")), None).is_err());
        assert!(require_admin_basic(Some(&basic_header_value("admin", "")), Some("")).is_err());
        assert!(require_admin_basic(None, Some("s3cr3t")).is_err());

        assert!(
            require_admin_basic(Some(&basic_header_value("admin", "s3cr3t")), Some("s3cr3t"))
                .is_ok()
        );
        assert!(
            require_admin_basic(Some(&basic_header_value("admin", "wrong")), Some("s3cr3t"))
                .is_err()
        );
        assert!(
            require_admin_basic(Some(&basic_header_value("other", "s3cr3t")), Some("s3cr3t"))
                .is_err()
        );
        assert!(require_admin_basic(Some("Bearer s3cr3t"), Some("s3cr3t")).is_err());

        let encoded = neco_base64::encode(b"admin:s3cr3t");
        assert!(require_admin_basic(Some(&format!("basic {encoded}")), Some("s3cr3t")).is_ok());
    }

    #[test]
    fn admin_actor_identity_is_deterministic_and_body_sensitive() {
        let first = admin_actor_identity(
            "POST",
            "/xrpc/neco.pds.admin.updateAccountStatus",
            br#"{"did":"did:plc:alice","action":"suspend"}"#,
        )
        .expect("first identity");
        let second = admin_actor_identity(
            "POST",
            "/xrpc/neco.pds.admin.updateAccountStatus",
            br#"{"did":"did:plc:alice","action":"suspend"}"#,
        )
        .expect("second identity");
        let different_body = admin_actor_identity(
            "POST",
            "/xrpc/neco.pds.admin.updateAccountStatus",
            br#"{"did":"did:plc:alice","action":"takedown"}"#,
        )
        .expect("different body identity");
        let different_path = admin_actor_identity(
            "POST",
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            br#"{"did":"did:plc:alice","action":"suspend"}"#,
        )
        .expect("different path identity");
        assert_eq!(first, second);
        assert_eq!(first.len(), 64);
        assert_ne!(first, different_body);
        assert_ne!(first, different_path);
    }
}
