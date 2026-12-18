use std::collections::BTreeMap;

use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::http_host::{
    http::{Method, StatusCode},
    HostResponse, IntoResponse, Request, Response,
};
use serde_json::json;

use crate::admin::scope_includes_admin;
use crate::builder::SharedState;
use crate::oauth::dpop::{issue_dpop_nonce, DpopNonceNamespace};
use crate::oauth::metadata::{
    authorization_server_metadata_with_admin, protected_resource_metadata,
};
use crate::oauth::service::{
    advance_authorize_to_consent, approve_authorize, create_par, deny_authorize, exchange_code,
    prepare_authorize, refresh_token, reset_authorize_to_signin, revoke_token,
    validate_authorize_csrf, AuthenticatedAuthorizeSubject, AuthorizeStage, AuthorizeView,
    AuthorizeViewStage, ExchangeCodeInput, ParInput, PrepareAuthorizeOutcome, RefreshTokenInput,
    CONSENT_TTL_SECS,
};
use crate::oauth::OAuthAsError;

const CONSENT_COOKIE_PREFIX: &str = "neco_oauth_consent_";

fn consent_cookie_name(request_uri: &str) -> Result<String, OAuthAsError> {
    let digest = neco_sha2::Sha256::digest(request_uri.as_bytes()).map_err(|err| {
        OAuthAsError::new(
            500,
            "server_error",
            "consent_cookie_name",
            "SHA-256 computation failed",
        )
        .with_source(err)
    })?;
    let suffix = crate::core::hex_lower(&digest[..8]);
    Ok(format!("{CONSENT_COOKIE_PREFIX}{suffix}"))
}

enum AuthorizeDecision {
    SignIn,
    Approve,
    Deny,
    Switch,
}

impl AuthorizeDecision {
    fn parse(raw: Option<&str>) -> Option<Self> {
        match raw {
            Some("signin") => Some(Self::SignIn),
            Some("approve") => Some(Self::Approve),
            Some("deny") => Some(Self::Deny),
            Some("switch") => Some(Self::Switch),
            _ => None,
        }
    }
}

fn is_https_endpoint(pds_endpoint: &str) -> bool {
    pds_endpoint
        .trim()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

fn format_set_consent_cookie(cookie_name: &str, token: &str, pds_endpoint: &str) -> String {
    let suffix = if is_https_endpoint(pds_endpoint) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{cookie_name}={token}; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age={CONSENT_TTL_SECS}{suffix}"
    )
}

fn format_clear_consent_cookie(cookie_name: &str, pds_endpoint: &str) -> String {
    let suffix = if is_https_endpoint(pds_endpoint) {
        "; Secure"
    } else {
        ""
    };
    format!("{cookie_name}=; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age=0{suffix}")
}

fn extract_consent_cookie<'a>(
    headers: &'a neco_atproto_server_core::http_host::http::HeaderMap,
    cookie_name: &str,
) -> Option<&'a str> {
    let mut found: Option<&'a str> = None;
    for (name, value) in headers.iter() {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((raw_name, raw_value)) = trimmed.split_once('=') else {
                continue;
            };
            if raw_name.trim() == cookie_name {
                if found.is_some() {
                    return None;
                }
                let candidate = raw_value.trim();
                if candidate.is_empty() {
                    return None;
                }
                found = Some(candidate);
            }
        }
    }
    found
}

fn html_authorize_response(status: StatusCode, html: String, set_cookie: Option<&str>) -> Response {
    let mut resp = (
        status,
        [("content-type", "text/html; charset=utf-8")],
        html.into_bytes(),
    )
        .into_response();
    resp = attach_header(resp, "cache-control", "no-store");
    resp = attach_header(resp, "pragma", "no-cache");
    resp = attach_header(resp, "content-security-policy", "frame-ancestors 'none'");
    resp = attach_header(resp, "x-frame-options", "DENY");
    if let Some(cookie) = set_cookie {
        resp = attach_header(resp, "set-cookie", cookie);
    }
    resp
}

fn redirect_authorize_response(location: &str, cookie_name: &str, pds_endpoint: &str) -> Response {
    let clear_cookie = format_clear_consent_cookie(cookie_name, pds_endpoint);
    let mut resp = (StatusCode::from_u16(303), "").into_response();
    resp = attach_header(resp, "location", location);
    resp = attach_header(resp, "set-cookie", &clear_cookie);
    resp = attach_header(resp, "cache-control", "no-store");
    resp = attach_header(resp, "pragma", "no-cache");
    resp
}

pub fn attach_header(response: Response, name: &str, value: &str) -> Response {
    match response {
        HostResponse::Http(core) => HostResponse::Http(core.with_header(name, value)),
        other => other,
    }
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
    body: &serde_json::Value,
    encode: F,
) -> Result<Response, ServerFailure>
where
    F: FnOnce(&serde_json::Value) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let bytes = encode(body).map_err(|source| {
        ServerFailure::new("json_response_with", "JSON response body").with_source(source)
    })?;
    Ok((status, [("content-type", "application/json")], bytes).into_response())
}

pub fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    match json_response_with(status, body, serde_json::to_vec) {
        Ok(response) => response,
        Err(_err) => internal_server_error_response(),
    }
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

fn display_host(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(parsed) => match (parsed.host_str(), parsed.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => raw.to_owned(),
        },
        Err(_) => raw.to_owned(),
    }
}

fn scope_description(token: &str) -> &'static str {
    match token {
        "atproto" => "Verify your identity and access basic AT Protocol features",
        "transition:generic" => "Read and write records, upload media, and manage account data",
        "transition:chat.bsky" => "Read and send direct messages",
        "transition:email" => "Read your account email address",
        "neco:pds.admin" => {
            "Administer this PDS server, including accounts, invite codes, and repositories"
        }
        _ => "Custom permission requested by this application",
    }
}

fn scope_short_label(token: &str) -> &'static str {
    match token {
        "atproto" => "Identity and basic access",
        "transition:generic" => "Records, media, and account data",
        "transition:chat.bsky" => "Direct messages",
        "transition:email" => "Email address",
        "neco:pds.admin" => "PDS server administration",
        _ => "Custom permission",
    }
}

fn is_known_scope(token: &str) -> bool {
    matches!(
        token,
        "atproto"
            | "transition:generic"
            | "transition:chat.bsky"
            | "transition:email"
            | "neco:pds.admin"
    )
}

fn render_scope_summary(scope: &str) -> String {
    let mut items = String::new();
    for token in scope.split_whitespace() {
        let label = scope_short_label(token);
        if is_known_scope(token) {
            items.push_str(&format!("<li class=\"summary-item\">{label}</li>"));
        } else {
            let escaped_token = html_escape(token);
            items.push_str(&format!(
                "<li class=\"summary-item\">{label} <span class=\"summary-id\">{escaped_token}</span></li>"
            ));
        }
    }
    if items.is_empty() {
        items.push_str("<li class=\"summary-item\">No additional permissions requested</li>");
    }
    items
}

fn render_scope_items(scope: &str) -> String {
    let mut items = String::new();
    for token in scope.split_whitespace() {
        let escaped_token = html_escape(token);
        let desc = scope_description(token);
        items.push_str(&format!(
            "<li class=\"scope-item\"><span class=\"scope-desc\">{desc}</span><span class=\"scope-id\">{escaped_token}</span></li>"
        ));
    }
    if items.is_empty() {
        items.push_str(
            "<li class=\"scope-item\"><span class=\"scope-desc\">No additional permissions requested</span></li>",
        );
    }
    items
}

fn render_authorize_html(
    view: &AuthorizeView,
    pds_endpoint: &str,
    error_message: Option<&str>,
) -> String {
    let pds_host = html_escape(&display_host(pds_endpoint));
    let pds_issuer = html_escape(pds_endpoint);
    let client_host = html_escape(&display_host(&view.client_id));
    let client_id = html_escape(&view.client_id);
    let request_uri = html_escape(&view.request_uri);
    let redirect_uri = html_escape(&view.redirect_uri);
    let csrf_token = html_escape(&view.csrf_token);
    let error_block = error_message
        .map(|msg| {
            format!(
                "<div class=\"notice\" role=\"alert\">{}</div>",
                html_escape(msg)
            )
        })
        .unwrap_or_default();

    let (page_title, left_pane, right_pane) = match &view.stage {
        AuthorizeViewStage::SignIn => {
            let login_hint = html_escape(view.login_hint.as_deref().unwrap_or(""));
            let scope_summary = render_scope_summary(&view.scope);
            let left = format!(
                "<div>\
<p class=\"issuer\" title=\"{pds_issuer}\">{pds_host}</p>\
<h1>Sign in</h1>\
<p class=\"lead\"><strong>{client_host}</strong> wants to connect to your account.</p>\
</div>\
<div class=\"left-details\">\
<dl class=\"meta\">\
<div class=\"meta-row\"><dt>Client</dt><dd>{client_id}</dd></div>\
<div class=\"meta-row\"><dt>Redirect</dt><dd title=\"{redirect_uri}\">{redirect_uri}</dd></div>\
</dl>\
<div class=\"summary\">\
<p class=\"summary-note\">Next, you will review and approve these permissions:</p>\
<ul class=\"summary-list\">{scope_summary}</ul>\
</div>\
</div>"
            );
            let right = format!(
                "<p class=\"step-label\">Step 1 of 2 · Sign in</p>\
{error_block}\
<form class=\"form\" method=\"post\" action=\"/oauth/authorize\">\
<input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">\
<input type=\"hidden\" name=\"request_uri\" value=\"{request_uri}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\
<div class=\"field\">\
<label class=\"field-label\" for=\"identifier\">Handle or DID</label>\
<input id=\"identifier\" class=\"field-input\" type=\"text\" name=\"identifier\" value=\"{login_hint}\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" placeholder=\"alice.example.com or did:plc:...\" required>\
</div>\
<div class=\"field\">\
<label class=\"field-label\" for=\"password\">Password</label>\
<input id=\"password\" class=\"field-input\" type=\"password\" name=\"password\" autocomplete=\"current-password\">\
</div>\
<div class=\"actions\">\
<button class=\"btn btn-primary\" type=\"submit\" name=\"decision\" value=\"signin\">Sign in</button>\
<button class=\"btn btn-quiet\" type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate>Cancel</button>\
</div>\
</form>"
            );
            (format!("Sign in · {pds_host}"), left, right)
        }
        AuthorizeViewStage::Consent { subject } => {
            let subject_handle = html_escape(&subject.handle);
            let subject_did = html_escape(&subject.did);
            let scope_items = render_scope_items(&view.scope);
            let left = format!(
                "<div>\
<p class=\"issuer\" title=\"{pds_issuer}\">{pds_host}</p>\
<h1>Authorize</h1>\
<p class=\"lead\">Allow <strong>{client_host}</strong> to access your account?</p>\
</div>\
<div class=\"left-details\">\
<div class=\"account\">\
<div class=\"account-info\">\
<span class=\"meta-label\">Account</span>\
<span class=\"account-handle\">@{subject_handle}</span>\
<span class=\"account-did\">{subject_did}</span>\
</div>\
<form class=\"switch-form\" method=\"post\" action=\"/oauth/authorize\">\
<input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">\
<input type=\"hidden\" name=\"request_uri\" value=\"{request_uri}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\
<button class=\"btn-link\" type=\"submit\" name=\"decision\" value=\"switch\" formnovalidate>Switch account</button>\
</form>\
</div>\
<dl class=\"meta\">\
<div class=\"meta-row\"><dt>Client</dt><dd>{client_id}</dd></div>\
<div class=\"meta-row\"><dt>Redirect</dt><dd title=\"{redirect_uri}\">{redirect_uri}</dd></div>\
</dl>\
</div>"
            );
            let right = format!(
                "<p class=\"step-label\">Step 2 of 2 · Review permissions</p>\
{error_block}\
<ul class=\"scopes\">{scope_items}</ul>\
<form class=\"form\" method=\"post\" action=\"/oauth/authorize\">\
<input type=\"hidden\" name=\"client_id\" value=\"{client_id}\">\
<input type=\"hidden\" name=\"request_uri\" value=\"{request_uri}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_token}\">\
<div class=\"actions\">\
<button class=\"btn btn-primary\" type=\"submit\" name=\"decision\" value=\"approve\">Authorize</button>\
<button class=\"btn btn-quiet\" type=\"submit\" name=\"decision\" value=\"deny\" formnovalidate>Deny</button>\
</div>\
</form>"
            );
            (format!("Authorize · {pds_host}"), left, right)
        }
    };

    format!(
        "<!doctype html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{page_title}</title>\
<style>\
:root{{\
--bg:#ffffff;\
--ink:#111827;\
--ink-muted:#576273;\
--ink-subtle:#768294;\
--line:#e3e7ee;\
--line-strong:#c6ceda;\
--accent:#1185fe;\
--accent-hover:#006fe6;\
--accent-ink:#ffffff;\
--danger:#b42318;\
--danger-bg:#fef3f2;\
--danger-line:#f4c7c3;\
--sans:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Inter,Roboto,Helvetica,Arial,sans-serif;\
}}\
@media(prefers-color-scheme:dark){{\
:root{{\
--bg:#111317;\
--ink:#f1f4f8;\
--ink-muted:#9aa5b4;\
--ink-subtle:#727e91;\
--line:#252b35;\
--line-strong:#384150;\
--accent:#208bfe;\
--accent-hover:#3b9bff;\
--accent-ink:#ffffff;\
--danger:#fca5a5;\
--danger-bg:#271618;\
--danger-line:#5e292e;\
}}\
}}\
*,*::before,*::after{{box-sizing:border-box;}}\
html,body{{margin:0;padding:0;min-height:100%;}}\
body{{\
background:var(--bg);\
color:var(--ink);\
font-family:var(--sans);\
font-size:15px;\
line-height:1.5;\
-webkit-font-smoothing:antialiased;\
display:flex;\
align-items:center;\
justify-content:center;\
min-height:100vh;\
}}\
.shell{{width:100%;max-width:840px;margin:0 auto;padding:48px 28px;}}\
.split{{display:grid;grid-template-columns:minmax(0,0.92fr) minmax(0,1.08fr);}}\
.pane-left{{\
padding-right:40px;\
border-right:1px solid var(--line);\
display:flex;\
flex-direction:column;\
justify-content:space-between;\
gap:28px;\
}}\
.pane-right{{padding-left:40px;}}\
.issuer{{\
margin:0 0 14px;\
font-size:12.5px;\
color:var(--ink-subtle);\
letter-spacing:0.01em;\
overflow-wrap:anywhere;\
}}\
h1{{\
margin:0 0 12px;\
font-size:30px;\
line-height:1.18;\
font-weight:650;\
letter-spacing:-0.025em;\
color:var(--ink);\
}}\
.lead{{margin:0;color:var(--ink-muted);font-size:15px;line-height:1.55;}}\
.lead strong{{color:var(--ink);font-weight:600;overflow-wrap:anywhere;}}\
.left-details{{display:grid;gap:20px;}}\
.meta{{margin:0;padding-top:18px;border-top:1px solid var(--line);display:grid;gap:14px;}}\
.meta-row{{display:grid;gap:3px;}}\
.meta-row dt,.meta-label{{\
font-size:11px;\
text-transform:uppercase;\
letter-spacing:0.06em;\
color:var(--ink-subtle);\
font-weight:600;\
}}\
.meta-row dd{{\
margin:0;\
font-size:12.5px;\
line-height:1.45;\
color:var(--ink-muted);\
overflow-wrap:anywhere;\
}}\
.summary{{padding-top:18px;border-top:1px solid var(--line);display:grid;gap:8px;}}\
.summary-note{{margin:0;font-size:12.5px;color:var(--ink-subtle);line-height:1.45;}}\
.summary-list{{list-style:none;margin:0;padding:0;display:grid;gap:4px;}}\
.summary-item{{font-size:13px;color:var(--ink-muted);line-height:1.45;}}\
.summary-id{{font-size:12px;color:var(--ink-subtle);overflow-wrap:anywhere;}}\
.account{{padding-top:18px;border-top:1px solid var(--line);display:grid;gap:10px;}}\
.account-info{{display:grid;gap:2px;}}\
.account-handle{{font-size:14.5px;font-weight:600;color:var(--ink);overflow-wrap:anywhere;}}\
.account-did{{font-size:12px;color:var(--ink-subtle);overflow-wrap:anywhere;}}\
.switch-form{{margin:0;}}\
.btn-link{{\
appearance:none;\
background:transparent;\
border:none;\
padding:0;\
font-family:inherit;\
font-size:13px;\
font-weight:500;\
color:var(--accent);\
cursor:pointer;\
text-decoration:none;\
}}\
.btn-link:hover{{color:var(--accent-hover);text-decoration:underline;}}\
.step-label{{\
margin:0 0 18px;\
font-size:12px;\
letter-spacing:0.04em;\
text-transform:uppercase;\
color:var(--ink-subtle);\
font-weight:600;\
}}\
.scopes{{list-style:none;margin:0 0 24px;padding:0;border-top:1px solid var(--line);}}\
.scope-item{{\
display:grid;\
gap:3px;\
padding:12px 0;\
border-bottom:1px solid var(--line);\
}}\
.scope-desc{{font-size:14px;color:var(--ink);line-height:1.45;}}\
.scope-id{{font-size:12px;color:var(--ink-subtle);line-height:1.35;overflow-wrap:anywhere;}}\
.notice{{\
margin:0 0 18px;\
padding:10px 12px;\
border:1px solid var(--danger-line);\
background:var(--danger-bg);\
color:var(--danger);\
border-radius:6px;\
font-size:13.5px;\
line-height:1.45;\
}}\
.form{{display:grid;gap:14px;}}\
.field{{display:grid;gap:6px;}}\
.field-label{{font-size:13px;font-weight:550;color:var(--ink-muted);}}\
.field-input{{\
width:100%;\
padding:10px 12px;\
font-family:inherit;\
font-size:15px;\
color:var(--ink);\
background:var(--bg);\
border:1px solid var(--line-strong);\
border-radius:6px;\
outline:none;\
transition:border-color 120ms ease;\
}}\
.field-input:focus{{border-color:var(--accent);}}\
.actions{{display:flex;gap:10px;margin-top:6px;}}\
.btn{{\
appearance:none;\
font-family:inherit;\
font-size:14px;\
font-weight:600;\
line-height:1;\
padding:11px 18px;\
border-radius:6px;\
cursor:pointer;\
transition:background-color 120ms ease,border-color 120ms ease,color 120ms ease;\
}}\
.btn-primary{{\
flex:1;\
background:var(--accent);\
color:var(--accent-ink);\
border:1px solid var(--accent);\
}}\
.btn-primary:hover{{background:var(--accent-hover);border-color:var(--accent-hover);}}\
.btn-quiet{{\
background:transparent;\
color:var(--ink-muted);\
border:1px solid var(--line-strong);\
}}\
.btn-quiet:hover{{color:var(--ink);border-color:var(--ink-muted);}}\
@media(max-width:759px){{\
body{{align-items:flex-start;}}\
.shell{{padding:28px 20px 40px;}}\
.split{{grid-template-columns:1fr;}}\
.pane-left{{\
padding-right:0;\
padding-bottom:24px;\
border-right:none;\
border-bottom:1px solid var(--line);\
gap:20px;\
}}\
.pane-right{{padding-left:0;padding-top:24px;}}\
}}\
</style>\
</head>\
<body>\
<main class=\"shell\">\
<div class=\"split\">\
<section class=\"pane-left\">{left_pane}</section>\
<section class=\"pane-right\">{right_pane}</section>\
</div>\
</main>\
</body>\
</html>"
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
    let (endpoint, include_admin_scope) = match state.lock() {
        Ok(core) => (
            core.pds_endpoint.clone(),
            !core.admin_config.admin_dids.is_empty(),
        ),
        Err(_) => {
            return oauth_error_response(&OAuthAsError::new(
                500,
                "server_error",
                "authorization_server_metadata",
                "PDS state lock is poisoned",
            ));
        }
    };
    json_response(
        StatusCode::OK,
        &authorization_server_metadata_with_admin(&endpoint, include_admin_scope),
    )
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
    let endpoint = core.pds_endpoint.clone();
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_par",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let result = create_par(
        &core.store,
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

fn render_consent_session_mismatch_html(client_id: &str, pds_endpoint: &str) -> String {
    let pds_host = html_escape(&display_host(pds_endpoint));
    let pds_issuer = html_escape(pds_endpoint);
    let client_host = html_escape(&display_host(client_id));
    format!(
        "<!doctype html>\
<html lang=\"en\">\
<head>\
<meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Session unavailable · {pds_host}</title>\
<style>\
:root{{\
--bg:#ffffff;\
--ink:#111827;\
--ink-muted:#576273;\
--ink-subtle:#768294;\
--line:#e3e7ee;\
--sans:-apple-system,BlinkMacSystemFont,\"Segoe UI\",Inter,Roboto,Helvetica,Arial,sans-serif;\
}}\
@media(prefers-color-scheme:dark){{\
:root{{\
--bg:#111317;\
--ink:#f1f4f8;\
--ink-muted:#9aa5b4;\
--ink-subtle:#727e91;\
--line:#252b35;\
}}\
}}\
*,*::before,*::after{{box-sizing:border-box;}}\
html,body{{margin:0;padding:0;min-height:100%;}}\
body{{\
background:var(--bg);\
color:var(--ink);\
font-family:var(--sans);\
font-size:15px;\
line-height:1.55;\
-webkit-font-smoothing:antialiased;\
display:flex;\
align-items:center;\
justify-content:center;\
min-height:100vh;\
}}\
.shell{{width:100%;max-width:540px;margin:0 auto;padding:48px 28px;border-top:1px solid var(--line);border-bottom:1px solid var(--line);}}\
.issuer{{margin:0 0 12px;font-size:12.5px;color:var(--ink-subtle);overflow-wrap:anywhere;}}\
h1{{margin:0 0 12px;font-size:26px;line-height:1.2;font-weight:650;letter-spacing:-0.02em;}}\
p{{margin:0;color:var(--ink-muted);}}\
strong{{color:var(--ink);font-weight:600;overflow-wrap:anywhere;}}\
</style>\
</head>\
<body>\
<main class=\"shell\">\
<p class=\"issuer\" title=\"{pds_issuer}\">{pds_host}</p>\
<h1>Session in progress elsewhere</h1>\
<p>This authorization request is already in progress in another browser session. Start sign-in again from <strong>{client_host}</strong> to continue.</p>\
</main>\
</body>\
</html>"
    )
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
    let cookie_name = match consent_cookie_name(request_uri) {
        Ok(name) => name,
        Err(err) => return oauth_error_response(&err),
    };
    let consent_cookie = extract_consent_cookie(request.headers(), &cookie_name).map(str::to_owned);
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
    let endpoint = core.pds_endpoint.clone();
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_authorize_get",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let admin_settings = crate::AdminSettings::from_admin_config(&core.admin_config);
    let result = prepare_authorize(
        &core.store,
        &admin_settings,
        client_id,
        request_uri,
        consent_cookie.as_deref(),
        now,
    );
    drop(core);

    match result {
        Ok(PrepareAuthorizeOutcome::Ready(view)) => {
            let html = render_authorize_html(&view, &endpoint, None);
            html_authorize_response(StatusCode::OK, html, None)
        }
        Ok(PrepareAuthorizeOutcome::ConsentSessionMismatch { client_id }) => {
            let html = render_consent_session_mismatch_html(&client_id, &endpoint);
            html_authorize_response(StatusCode::BAD_REQUEST, html, None)
        }
        Err(err) => {
            let mut resp = oauth_error_response(&err);
            if err.status == 401 || err.status == 403 {
                let clear_cookie = format_clear_consent_cookie(&cookie_name, &endpoint);
                resp = attach_header(resp, "set-cookie", &clear_cookie);
            }
            resp
        }
    }
}

fn handle_authorize_post(request: Request, state: SharedState) -> Response {
    let headers = request.headers().clone();
    let body = request.into_body();
    let form = parse_form_urlencoded(&body);
    let Some(decision) = AuthorizeDecision::parse(form.get("decision").map(String::as_str)) else {
        return oauth_error_response(&OAuthAsError::new(
            400,
            "invalid_request",
            "handle_authorize_post",
            "decision must be one of signin, approve, deny, or switch",
        ));
    };
    let client_id = form.get("client_id").map(String::as_str).unwrap_or("");
    let request_uri = form.get("request_uri").map(String::as_str).unwrap_or("");
    let csrf_token = form.get("csrf_token").map(String::as_str).unwrap_or("");
    let identifier = form.get("identifier").map(String::as_str).unwrap_or("");
    let password = form.get("password").map(String::as_str).unwrap_or("");
    let cookie_name = match consent_cookie_name(request_uri) {
        Ok(name) => name,
        Err(err) => return oauth_error_response(&err),
    };
    let consent_cookie = extract_consent_cookie(&headers, &cookie_name).map(str::to_owned);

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
    let endpoint = core.pds_endpoint.clone();
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_authorize_post",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let par = match validate_authorize_csrf(&core.store, client_id, request_uri, csrf_token, now) {
        Ok(par) => par,
        Err(err) => return oauth_error_response(&err),
    };

    match decision {
        AuthorizeDecision::Deny => {
            match deny_authorize(&core.store, &endpoint, &par, consent_cookie.as_deref()) {
                Ok(location) => redirect_authorize_response(&location, &cookie_name, &endpoint),
                Err(err) => oauth_error_response(&err),
            }
        }
        AuthorizeDecision::Switch => {
            match reset_authorize_to_signin(&core.store, par, consent_cookie.as_deref(), now) {
                Ok(view) => {
                    let html = render_authorize_html(&view, &endpoint, None);
                    let clear_cookie = format_clear_consent_cookie(&cookie_name, &endpoint);
                    html_authorize_response(StatusCode::OK, html, Some(&clear_cookie))
                }
                Err(err) => oauth_error_response(&err),
            }
        }
        AuthorizeDecision::SignIn => {
            if !matches!(par.stage, AuthorizeStage::SignIn) {
                return oauth_error_response(&OAuthAsError::new(
                    400,
                    "invalid_request",
                    "handle_authorize_post",
                    "sign-in is only valid before advancing to consent",
                ));
            }
            let account = match core.authenticate_account_credentials(identifier, password) {
                Ok(account) => account,
                Err(crate::core::PdsError::InvalidCredentials { .. }) => {
                    let view = AuthorizeView {
                        request_uri: par.request_uri,
                        client_id: par.client_id,
                        redirect_uri: par.redirect_uri,
                        scope: par.scope,
                        login_hint: Some(identifier.to_owned()),
                        csrf_token: par.csrf_token,
                        stage: AuthorizeViewStage::SignIn,
                    };
                    let html = render_authorize_html(
                        &view,
                        &endpoint,
                        Some("Invalid handle/DID or password."),
                    );
                    return html_authorize_response(StatusCode::UNAUTHORIZED, html, None);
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
            if scope_includes_admin(&par.scope) && !core.admin_config.is_admin_did(&account.did) {
                let view = AuthorizeView {
                    request_uri: par.request_uri,
                    client_id: par.client_id,
                    redirect_uri: par.redirect_uri,
                    scope: par.scope,
                    login_hint: Some(identifier.to_owned()),
                    csrf_token: par.csrf_token,
                    stage: AuthorizeViewStage::SignIn,
                };
                let html = render_authorize_html(
                    &view,
                    &endpoint,
                    Some("This account does not have administrator privileges on this PDS."),
                );
                return html_authorize_response(StatusCode::from_u16(403), html, None);
            }
            let subject = AuthenticatedAuthorizeSubject {
                did: account.did.as_str().to_owned(),
                handle: account.handle.as_str().to_owned(),
            };
            match advance_authorize_to_consent(&core.store, par, subject, now) {
                Ok(transition) => {
                    let html = render_authorize_html(&transition.view, &endpoint, None);
                    let set_cookie = format_set_consent_cookie(
                        &cookie_name,
                        &transition.consent_cookie_token,
                        &endpoint,
                    );
                    html_authorize_response(StatusCode::OK, html, Some(&set_cookie))
                }
                Err(err) => oauth_error_response(&err),
            }
        }
        AuthorizeDecision::Approve => {
            let admin_settings = crate::AdminSettings::from_admin_config(&core.admin_config);
            match approve_authorize(
                &core.store,
                &admin_settings,
                &endpoint,
                &par,
                consent_cookie.as_deref(),
                now,
            ) {
                Ok(location) => redirect_authorize_response(&location, &cookie_name, &endpoint),
                Err(err) => {
                    let mut resp = oauth_error_response(&err);
                    if err.status == 401 || err.status == 403 {
                        let clear_cookie = format_clear_consent_cookie(&cookie_name, &endpoint);
                        resp = attach_header(resp, "set-cookie", &clear_cookie);
                    }
                    resp
                }
            }
        }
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
    let endpoint = core.pds_endpoint.clone();
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_token",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
    let admin_settings = crate::AdminSettings::from_admin_config(&core.admin_config);
    let result = match grant_type {
        "authorization_code" => exchange_code(
            &core.store,
            &admin_settings,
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
            &core.store,
            &admin_settings,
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
            let nonce =
                match issue_dpop_nonce(&core.store, DpopNonceNamespace::AuthorizationServer, now) {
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
    let now = match crate::api::pds_current_timestamp() {
        Ok(now) => now,
        Err(err) => {
            return oauth_error_response(
                &OAuthAsError::new(
                    500,
                    "server_error",
                    "handle_revoke",
                    "system clock before Unix epoch",
                )
                .with_source(err),
            );
        }
    };
    let result = revoke_token(&core.store, token, now);
    drop(core);

    match result {
        Ok(nonce) => {
            let mut resp = json_response(StatusCode::OK, &json!({}));
            resp = attach_header(resp, "dpop-nonce", &nonce);
            resp = attach_header(resp, "cache-control", "no-store");
            resp = attach_header(resp, "pragma", "no-cache");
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
    fn render_authorize_html_escapes_dynamic_fields_and_avoids_code_block_styles() {
        let signin_view = AuthorizeView {
            request_uri: "urn:ietf:params:oauth:request_uri:req<1>".to_owned(),
            client_id: "https://app.example.com/meta?x=\"<script>\"".to_owned(),
            redirect_uri: "https://app.example.com/cb?a=1&b='2'".to_owned(),
            scope: "atproto transition:generic neco:pds.admin custom:<tag>".to_owned(),
            login_hint: Some("alice<@example.com>".to_owned()),
            csrf_token: "csrf&\"tok\"".to_owned(),
            stage: AuthorizeViewStage::SignIn,
        };
        let signin_html = render_authorize_html(
            &signin_view,
            "https://pds.example.com",
            Some("Invalid <credentials> & \"password\""),
        );

        assert!(!signin_html.contains("<script>"));
        assert!(!signin_html.contains("custom:<tag>"));
        assert!(!signin_html.contains("Invalid <credentials>"));
        assert!(!signin_html.contains("<code"));
        assert!(!signin_html.contains("</code"));
        assert!(!signin_html.contains(".scope-token"));
        assert!(!signin_html.contains("box-shadow"));
        assert!(!signin_html.contains("--surface"));
        assert!(signin_html.contains("&lt;script&gt;"));
        assert!(signin_html.contains("custom:&lt;tag&gt;"));
        assert!(signin_html.contains("Invalid &lt;credentials&gt; &amp; &quot;password&quot;"));
        assert!(signin_html.contains("pds.example.com"));
        assert!(signin_html.contains("Step 1 of 2 · Sign in"));
        assert!(signin_html.contains("wants to connect to your account."));
        assert!(signin_html.contains("PDS server administration"));
        assert!(signin_html.contains(
            "name=\"client_id\" value=\"https://app.example.com/meta?x=&quot;&lt;script&gt;&quot;\""
        ));
        assert!(signin_html.contains(
            "name=\"request_uri\" value=\"urn:ietf:params:oauth:request_uri:req&lt;1&gt;\""
        ));
        assert!(signin_html.contains("name=\"csrf_token\" value=\"csrf&amp;&quot;tok&quot;\""));
        assert!(signin_html.contains("value=\"alice&lt;@example.com&gt;\""));
        assert!(signin_html.contains("title=\"https://app.example.com/cb?a=1&amp;b=&#39;2&#39;\""));
        assert!(signin_html.contains("name=\"decision\" value=\"signin\""));
        assert!(signin_html.contains("name=\"decision\" value=\"deny\""));
        assert!(!signin_html.contains("name=\"decision\" value=\"approve\""));

        let consent_view = AuthorizeView {
            stage: AuthorizeViewStage::Consent {
                subject: AuthenticatedAuthorizeSubject {
                    did: "did:plc:alice<1>&\"".to_owned(),
                    handle: "alice<h>&'test'".to_owned(),
                },
            },
            ..signin_view.clone()
        };
        let consent_html = render_authorize_html(
            &consent_view,
            "https://pds.example.com",
            Some("Consent <notice>"),
        );

        assert!(!consent_html.contains("<script>"));
        assert!(!consent_html.contains("custom:<tag>"));
        assert!(!consent_html.contains("alice<h>"));
        assert!(!consent_html.contains("did:plc:alice<1>"));
        assert!(!consent_html.contains("Consent <notice>"));
        assert!(!consent_html.contains("<code"));
        assert!(!consent_html.contains("</code"));
        assert!(!consent_html.contains(".scope-token"));
        assert!(!consent_html.contains("box-shadow"));
        assert!(consent_html.contains("Step 2 of 2 · Review permissions"));
        assert!(consent_html.contains("to access your account?"));
        assert!(consent_html.contains("@alice&lt;h&gt;&amp;&#39;test&#39;"));
        assert!(consent_html.contains("did:plc:alice&lt;1&gt;&amp;&quot;"));
        assert!(consent_html.contains(
            "Administer this PDS server, including accounts, invite codes, and repositories"
        ));
        assert!(consent_html.contains("name=\"decision\" value=\"approve\""));
        assert!(consent_html.contains("name=\"decision\" value=\"deny\""));
        assert!(consent_html.contains("name=\"decision\" value=\"switch\""));

        let fallback_html = render_authorize_html(&signin_view, "not-a-url<pds>&\"", None);
        assert!(!fallback_html.contains("<pds>"));
        assert!(fallback_html.contains("not-a-url&lt;pds&gt;&amp;&quot;"));
    }

    #[test]
    fn consent_cookie_formatting_and_extraction_honor_scheme_and_reject_ambiguity() {
        let name = consent_cookie_name("urn:ietf:params:oauth:request_uri:abc").expect("name");
        let other_name =
            consent_cookie_name("urn:ietf:params:oauth:request_uri:xyz").expect("other name");
        assert!(name.starts_with("neco_oauth_consent_"));
        assert_eq!(name.len(), "neco_oauth_consent_".len() + 16);
        assert_ne!(name, other_name);

        let http_cookie = format_set_consent_cookie(&name, "tok123", "http://127.0.0.1:2583");
        assert_eq!(
            http_cookie,
            format!("{name}=tok123; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age=300")
        );
        let https_cookie = format_set_consent_cookie(&name, "tok123", "https://pds.example.com");
        assert_eq!(
            https_cookie,
            format!(
                "{name}=tok123; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age=300; Secure"
            )
        );
        let cleared_https = format_clear_consent_cookie(&name, "https://pds.example.com");
        assert_eq!(
            cleared_https,
            format!("{name}=; HttpOnly; SameSite=Lax; Path=/oauth/authorize; Max-Age=0; Secure")
        );

        let mut headers = neco_atproto_server_core::http_host::http::HeaderMap::new();
        headers.insert(
            "Cookie",
            format!("other=1; ;  {name} = abc_123 ; ; {other_name}=other_tok; theme=dark"),
        );
        assert_eq!(extract_consent_cookie(&headers, &name), Some("abc_123"));
        assert_eq!(
            extract_consent_cookie(&headers, &other_name),
            Some("other_tok")
        );

        let mut dup_headers = neco_atproto_server_core::http_host::http::HeaderMap::new();
        dup_headers.insert("cookie", format!("{name}=first; {name}=second"));
        assert_eq!(extract_consent_cookie(&dup_headers, &name), None);

        let mut dup_same_headers = neco_atproto_server_core::http_host::http::HeaderMap::new();
        dup_same_headers.insert("cookie", format!("{name}=same; {name}=same"));
        assert_eq!(extract_consent_cookie(&dup_same_headers, &name), None);

        let mut dup_empty_headers = neco_atproto_server_core::http_host::http::HeaderMap::new();
        dup_empty_headers.insert("cookie", format!("{name}=; {name}=valid"));
        assert_eq!(extract_consent_cookie(&dup_empty_headers, &name), None);

        let mut empty_headers = neco_atproto_server_core::http_host::http::HeaderMap::new();
        empty_headers.insert("cookie", format!("{name}="));
        assert_eq!(extract_consent_cookie(&empty_headers, &name), None);
    }

    #[test]
    fn mismatch_html_and_authorize_response_set_clickjacking_headers() {
        let html = render_consent_session_mismatch_html(
            "https://app<x>.example.com/client",
            "https://pds<y>.example.com",
        );
        assert!(!html.contains("<x>"));
        assert!(!html.contains("<y>"));
        assert!(!html.contains("<code"));
        assert!(!html.contains("<form"));
        assert!(!html.contains("csrf_token"));
        assert!(!html.contains("box-shadow"));

        let resp = html_authorize_response(StatusCode::BAD_REQUEST, html, None);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        if let HostResponse::Http(core) = resp {
            assert_eq!(core.headers.get("cache-control"), Some("no-store"));
            assert_eq!(core.headers.get("pragma"), Some("no-cache"));
            assert_eq!(
                core.headers.get("content-security-policy"),
                Some("frame-ancestors 'none'")
            );
            assert_eq!(core.headers.get("x-frame-options"), Some("DENY"));
            assert_eq!(core.headers.get("set-cookie"), None);
        } else {
            panic!("expected HTTP response");
        }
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

    #[test]
    fn handle_revoke_200_response_sets_no_store_and_pragma_no_cache() {
        let app = crate::PdsBuilder::new(neco_atproto_core::Did::new("did:web:pds.test").unwrap())
            .jwt_secret([0x55; 32])
            .build_test_fixture();
        let req = Request::new(Method::Post, "/oauth/revoke")
            .with_header("content-type", "application/x-www-form-urlencoded")
            .with_body(b"token=unknown-token".to_vec())
            .expect("request body");
        let resp = handle_revoke(req, app.state.clone());
        assert_eq!(resp.status(), StatusCode::OK);
        if let HostResponse::Http(core) = resp {
            assert_eq!(core.headers.get("cache-control"), Some("no-store"));
            assert_eq!(core.headers.get("pragma"), Some("no-cache"));
            assert!(core.headers.get("dpop-nonce").is_some());
        } else {
            panic!("expected HTTP response");
        }
    }

    #[test]
    fn oauth_json_response_failure_keeps_serde_source() {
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
}
