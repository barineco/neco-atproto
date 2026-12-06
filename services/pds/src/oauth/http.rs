use std::collections::BTreeMap;

use neco_atproto_server_core::http_host::{
    http::{Method, StatusCode},
    HostResponse, IntoResponse, Request, Response,
};
use serde_json::json;

use crate::builder::SharedState;
use crate::oauth::dpop::{issue_dpop_nonce, DpopNonceNamespace};
use crate::oauth::metadata::{authorization_server_metadata, protected_resource_metadata};
use crate::oauth::service::{
    approve_authorize, create_par, deny_authorize, exchange_code, prepare_authorize, refresh_token,
    revoke_token, validate_authorize_csrf, AuthorizeView, ExchangeCodeInput, ParInput,
    RefreshTokenInput,
};
use crate::oauth::OAuthAsError;

pub fn attach_header(response: Response, name: &str, value: &str) -> Response {
    match response {
        HostResponse::Http(core) => HostResponse::Http(core.with_header(name, value)),
        other => other,
    }
}

pub fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    (status, [("content-type", "application/json")], bytes).into_response()
}

pub fn oauth_error_response(err: &OAuthAsError) -> Response {
    let status = StatusCode::from_u16(err.status);
    let body = json!({
        "error": err.code,
        "error_description": err.violated_condition,
    });
    let mut response = json_response(status, &body);
    response = attach_header(response, "cache-control", "no-store");
    response = attach_header(response, "pragma", "no-cache");
    if let Some(nonce) = err.dpop_nonce.as_deref() {
        response = attach_header(response, "dpop-nonce", nonce);
    }
    if let Some(www_auth) = err.www_authenticate.as_deref() {
        response = attach_header(response, "www-authenticate", www_auth);
    }
    response
}

fn parse_form_urlencoded(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (key, value) in url::form_urlencoded::parse(bytes) {
        map.insert(key.into_owned(), value.into_owned());
    }
    map
}

fn parse_query_map(raw_query: Option<&str>) -> BTreeMap<String, String> {
    let Some(query) = raw_query else {
        return BTreeMap::new();
    };
    parse_form_urlencoded(query.as_bytes())
}

fn header_case_insensitive<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers()
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn render_authorize_html(view: &AuthorizeView, error_message: Option<&str>) -> String {
    let client_id = html_escape(&view.client_id);
    let request_uri = html_escape(&view.request_uri);
    let redirect_uri = html_escape(&view.redirect_uri);
    let scope = html_escape(&view.scope);
    let csrf_token = html_escape(&view.csrf_token);
    let login_hint = html_escape(view.login_hint.as_deref().unwrap_or(""));
    let error_block = error_message
        .map(|msg| {
            format!(
                "<p role=\"alert\" style=\"color:#b00020;font-weight:600;\">{}</p>",
                html_escape(msg)
            )
        })
        .unwrap_or_default();

    format!(
        "<!doctype html>\
<html lang=\"en\">\
<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Authorize Application</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;line-height:1.5;\">\
<h1>Sign in and Authorize</h1>\
<p><strong>Client:</strong> <code>{client_id}</code></p>\
<p><strong>Redirect:</strong> <code>{redirect_uri}</code></p>\
<p><strong>Scope:</strong> <code>{scope}</code></p>\
{error_block}\
<form method=\"post\" action=\"/oauth/authorize\">\
<input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">\
<input type=\"hidden\" name=\"request_uri\" value=\"{request_uri}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\
<div style=\"margin-bottom:12px;\"><label>Handle or DID<br><input type=\"text\" name=\"identifier\" value=\"{login_hint}\" required style=\"width:100%;padding:8px;\"></label></div>\
<div style=\"margin-bottom:16px;\"><label>Password<br><input type=\"password\" name=\"password\" style=\"width:100%;padding:8px;\"></label></div>\
<div style=\"display:flex;gap:12px;\">\
<button type=\"submit\" name=\"decision\" value=\"approve\" style=\"padding:8px 16px;\">Authorize</button>\
<button type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate style=\"padding:8px 16px;\">Deny</button>\
</div>\
</form>\
</body></html>"
    )
}

pub fn handle_protected_resource_metadata(state: SharedState) -> Response {
    let endpoint = match state.lock() {
        Ok(core) => core.pds_endpoint.clone(),
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "protected_resource_metadata",
                "PDS state lock is poisoned",
            ));
        }
    };
    json_response(StatusCode::OK, &protected_resource_metadata(&endpoint))
}

pub fn handle_authorization_server_metadata(state: SharedState) -> Response {
    let endpoint = match state.lock() {
        Ok(core) => core.pds_endpoint.clone(),
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "authorization_server_metadata",
                "PDS state lock is poisoned",
            ));
        }
    };
    json_response(StatusCode::OK, &authorization_server_metadata(&endpoint))
}

pub fn handle_par(request: Request, state: SharedState) -> Response {
    let dpop_header = header_case_insensitive(&request, "dpop").map(str::to_owned);
    let body = request.into_body();
    let form = parse_form_urlencoded(&body);
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "handle_par",
                "PDS state lock is poisoned",
            ));
        }
    };
    let store = match core.metadata_store() {
        Ok(store) => store,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_par",
                    "metadata store access failed",
                )
                .with_source(err),
            );
        }
    };
    let endpoint = core.pds_endpoint.clone();
    let now = crate::api::pds_current_timestamp();

    let result = create_par(
        store.as_ref(),
        &ParInput {
            pds_endpoint: &endpoint,
            dpop_header: dpop_header.as_deref(),
            response_type: form.get("response_type").map(String::as_str).unwrap_or(""),
            client_id: form.get("client_id").map(String::as_str).unwrap_or(""),
            redirect_uri: form.get("redirect_uri").map(String::as_str).unwrap_or(""),
            scope: form.get("scope").map(String::as_str).unwrap_or(""),
            state: form.get("state").map(String::as_str),
            code_challenge: form.get("code_challenge").map(String::as_str).unwrap_or(""),
            code_challenge_method: form
                .get("code_challenge_method")
                .map(String::as_str)
                .unwrap_or(""),
            login_hint: form.get("login_hint").map(String::as_str),
            client_assertion_type: form.get("client_assertion_type").map(String::as_str),
            client_assertion: form.get("client_assertion").map(String::as_str),
            now,
        },
    );
    drop(core);

    match result {
        Ok(out) => {
            let body = json!({
                "request_uri": out.request_uri,
                "expires_in": out.expires_in,
            });
            let mut resp = json_response(StatusCode::from_u16(201), &body);
            resp = attach_header(resp, "dpop-nonce", &out.dpop_nonce);
            resp = attach_header(resp, "cache-control", "no-store");
            resp = attach_header(resp, "pragma", "no-cache");
            resp
        }
        Err(err) => oauth_error_response(&err),
    }
}

pub fn handle_authorize(request: Request, state: SharedState) -> Response {
    match request.method() {
        Method::Get => handle_authorize_get(request, state),
        Method::Post => handle_authorize_post(request, state),
        _ => oauth_error_response(&OAuthAsError::new(
            405,
            "invalid_request",
            "handle_authorize",
            "method not allowed on /oauth/authorize",
        )),
    }
}

fn handle_authorize_get(request: Request, state: SharedState) -> Response {
    let query = parse_query_map(request.raw_query());
    let client_id = query.get("client_id").map(String::as_str).unwrap_or("");
    let request_uri = query.get("request_uri").map(String::as_str).unwrap_or("");
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "handle_authorize_get",
                "PDS state lock is poisoned",
            ));
        }
    };
    let store = match core.metadata_store() {
        Ok(store) => store,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_authorize_get",
                    "metadata store access failed",
                )
                .with_source(err),
            );
        }
    };
    let now = crate::api::pds_current_timestamp();

    let result = prepare_authorize(store.as_ref(), client_id, request_uri, now);
    drop(core);

    match result {
        Ok(view) => {
            let html = render_authorize_html(&view, None);
            let mut resp = (
                StatusCode::OK,
                [("content-type", "text/html; charset=utf-8")],
                html.into_bytes(),
            )
                .into_response();
            resp = attach_header(resp, "cache-control", "no-store");
            resp
        }
        Err(err) => oauth_error_response(&err),
    }
}

fn handle_authorize_post(request: Request, state: SharedState) -> Response {
    let body = request.into_body();
    let form = parse_form_urlencoded(&body);
    let client_id = form.get("client_id").map(String::as_str).unwrap_or("");
    let request_uri = form.get("request_uri").map(String::as_str).unwrap_or("");
    let csrf_token = form.get("csrf_token").map(String::as_str).unwrap_or("");
    let decision = form
        .get("decision")
        .map(String::as_str)
        .unwrap_or("approve");
    let identifier = form.get("identifier").map(String::as_str).unwrap_or("");
    let password = form.get("password").map(String::as_str).unwrap_or("");

    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "handle_authorize_post",
                "PDS state lock is poisoned",
            ));
        }
    };
    let store = match core.metadata_store() {
        Ok(store) => store,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_authorize_post",
                    "metadata store access failed",
                )
                .with_source(err),
            );
        }
    };
    let endpoint = core.pds_endpoint.clone();
    let now = crate::api::pds_current_timestamp();

    let par = match validate_authorize_csrf(store.as_ref(), client_id, request_uri, csrf_token, now)
    {
        Ok(par) => par,
        Err(err) => return oauth_error_response(&err),
    };

    if decision == "deny" {
        return match deny_authorize(store.as_ref(), &endpoint, &par) {
            Ok(location) => {
                let mut resp = (StatusCode::from_u16(303), "").into_response();
                resp = attach_header(resp, "location", &location);
                resp = attach_header(resp, "cache-control", "no-store");
                resp
            }
            Err(err) => oauth_error_response(&err),
        };
    }

    let authenticated_did = match core.authenticate_account_credentials(identifier, password) {
        Ok(account) => account.did.as_str().to_owned(),
        Err(crate::core::PdsError::InvalidCredentials) => {
            let view = AuthorizeView {
                request_uri: par.request_uri,
                client_id: par.client_id,
                redirect_uri: par.redirect_uri,
                scope: par.scope,
                login_hint: Some(identifier.to_owned()),
                csrf_token: par.csrf_token,
            };
            let html = render_authorize_html(&view, Some("Invalid handle/DID or password."));
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                [("content-type", "text/html; charset=utf-8")],
                html.into_bytes(),
            )
                .into_response();
            resp = attach_header(resp, "cache-control", "no-store");
            return resp;
        }
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_authorize_post",
                    "account credential verification failed",
                )
                .with_source(err),
            );
        }
    };

    match approve_authorize(store.as_ref(), &endpoint, &par, &authenticated_did, now) {
        Ok(location) => {
            let mut resp = (StatusCode::from_u16(303), "").into_response();
            resp = attach_header(resp, "location", &location);
            resp = attach_header(resp, "cache-control", "no-store");
            resp
        }
        Err(err) => oauth_error_response(&err),
    }
}

pub fn handle_token(request: Request, state: SharedState) -> Response {
    let dpop_header = header_case_insensitive(&request, "dpop").map(str::to_owned);
    let body = request.into_body();
    let form = parse_form_urlencoded(&body);
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "handle_token",
                "PDS state lock is poisoned",
            ));
        }
    };
    let store = match core.metadata_store() {
        Ok(store) => store,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_token",
                    "metadata store access failed",
                )
                .with_source(err),
            );
        }
    };
    let endpoint = core.pds_endpoint.clone();
    let now = crate::api::pds_current_timestamp();

    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let result = match grant_type {
        "authorization_code" => exchange_code(
            store.as_ref(),
            &ExchangeCodeInput {
                pds_endpoint: &endpoint,
                dpop_header: dpop_header.as_deref(),
                client_id: form.get("client_id").map(String::as_str).unwrap_or(""),
                redirect_uri: form.get("redirect_uri").map(String::as_str).unwrap_or(""),
                code: form.get("code").map(String::as_str).unwrap_or(""),
                code_verifier: form.get("code_verifier").map(String::as_str).unwrap_or(""),
                client_assertion_type: form.get("client_assertion_type").map(String::as_str),
                client_assertion: form.get("client_assertion").map(String::as_str),
                now,
            },
        ),
        "refresh_token" => refresh_token(
            store.as_ref(),
            &RefreshTokenInput {
                pds_endpoint: &endpoint,
                dpop_header: dpop_header.as_deref(),
                client_id: form.get("client_id").map(String::as_str).unwrap_or(""),
                refresh_token: form.get("refresh_token").map(String::as_str).unwrap_or(""),
                client_assertion_type: form.get("client_assertion_type").map(String::as_str),
                client_assertion: form.get("client_assertion").map(String::as_str),
                now,
            },
        ),
        _ => {
            let nonce = match issue_dpop_nonce(
                store.as_ref(),
                DpopNonceNamespace::AuthorizationServer,
                now,
            ) {
                Ok(nonce) => nonce,
                Err(err) => return oauth_error_response(&err),
            };
            Err(OAuthAsError::new(
                400,
                "unsupported_grant_type",
                "handle_token",
                "grant_type must be authorization_code or refresh_token",
            )
            .with_dpop_nonce(nonce))
        }
    };
    drop(core);

    match result {
        Ok(out) => {
            let body = json!({
                "access_token": out.access_token,
                "token_type": out.token_type,
                "expires_in": out.expires_in,
                "refresh_token": out.refresh_token,
                "scope": out.scope,
                "sub": out.sub,
                "iss": out.iss,
            });
            let mut resp = json_response(StatusCode::OK, &body);
            resp = attach_header(resp, "dpop-nonce", &out.dpop_nonce);
            resp = attach_header(resp, "cache-control", "no-store");
            resp = attach_header(resp, "pragma", "no-cache");
            resp
        }
        Err(err) => oauth_error_response(&err),
    }
}

pub fn handle_revoke(request: Request, state: SharedState) -> Response {
    let body = request.into_body();
    let form = parse_form_urlencoded(&body);
    let token = form.get("token").map(String::as_str).unwrap_or("");
    let core = match state.lock() {
        Ok(core) => core,
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "handle_revoke",
                "PDS state lock is poisoned",
            ));
        }
    };
    let store = match core.metadata_store() {
        Ok(store) => store,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_revoke",
                    "metadata store access failed",
                )
                .with_source(err),
            );
        }
    };
    let now = crate::api::pds_current_timestamp();

    let result = revoke_token(store.as_ref(), token, now);
    drop(core);

    match result {
        Ok(nonce) => {
            let mut resp = json_response(StatusCode::OK, &json!({}));
            resp = attach_header(resp, "dpop-nonce", &nonce);
            resp = attach_header(resp, "cache-control", "no-store");
            resp
        }
        Err(err) => oauth_error_response(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_neutralizes_special_characters() {
        assert_eq!(
            html_escape("<script>\"&'</script>"),
            "&lt;script&gt;&quot;&amp;&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn oauth_error_response_includes_nonce_and_www_authenticate() {
        let err = OAuthAsError::use_dpop_nonce_resource("test", "nonce-xyz".to_owned());
        let resp = oauth_error_response(&err);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        if let HostResponse::Http(core) = resp {
            assert_eq!(core.headers.get("dpop-nonce"), Some("nonce-xyz"));
            assert_eq!(
                core.headers.get("www-authenticate"),
                Some("DPoP error=\"use_dpop_nonce\"")
            );
        } else {
            panic!("expected HTTP response");
        }
    }
}
