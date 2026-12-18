use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use neco_atproto::oauth::{
    oauth_begin, oauth_complete, oauth_refresh, oauth_resource,
    slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
    store::{NonceKey, PendingKey},
    DpopNonce, OAuthClient, OAuthExecutionControl, OAuthHttpClient, OAuthLoginSubject,
    OAuthNetwork, OAuthPendingHandle, OAuthResourceRequest, OAuthSessionStore, OAuthStoreFailure,
    OAuthStoredBytes,
};
use neco_atproto::refresh_exchange::{ExchangeReport, RefreshExchange};
use neco_atproto_core::{AtIdentifier, Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::resolver::{
    IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
    ResolvingIdentity,
};
use neco_atproto_identity::types::SourceKind;
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};
use necoherence::network_effect::HostConfiguration;
use serde_json::{json, Value};
use url::Url;

const DEMO_HANDLE: &str = "demo.test";
const DEMO_PASSWORD: &str = "demo-password";
const ADMIN_HANDLE: &str = "admin.test";
const ADMIN_ACCOUNT_PASSWORD: &str = "admin-password";
const DEFAULT_ADMIN_PASSWORD: &str = "demo-admin-password";

struct DemoOAuthStore {
    pending: BTreeMap<PendingKey, OAuthStoredBytes>,
    active: Versioned<Occupant>,
    nonces: BTreeMap<NonceKey, DpopNonce>,
}

impl Default for DemoOAuthStore {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
            nonces: BTreeMap::new(),
        }
    }
}

impl OAuthSessionStore for DemoOAuthStore {
    fn load(&mut self, key: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.pending.get(key).cloned())
    }

    fn save(
        &mut self,
        key: &PendingKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        self.pending.insert(key.clone(), bytes.clone());
        Ok(())
    }

    fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure> {
        self.pending.remove(key);
        Ok(())
    }

    fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
        Ok(self.active.clone())
    }

    fn replace_active(
        &mut self,
        expected: SessionRevision,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        if self.active.revision != expected {
            return Err(OAuthStoreFailure::superseded(
                expected,
                self.active.revision,
            ));
        }
        let next_rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
        self.active = Versioned::new(next_rev, next);
        Ok(next_rev)
    }

    fn clear_active(
        &mut self,
        expected: SessionRevision,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        if self.active.revision != expected {
            return Err(OAuthStoreFailure::superseded(
                expected,
                self.active.revision,
            ));
        }
        match self.active.value {
            Occupant::Vacant => Ok(expected),
            Occupant::Session(_) => {
                let next_rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
                self.active = Versioned::new(next_rev, Occupant::Vacant);
                Ok(next_rev)
            }
        }
    }

    fn lock_refresh(&mut self, _: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        Ok(RefreshLockGuard::new(|| {}))
    }

    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        Ok(self.nonces.get(key).cloned())
    }

    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        self.nonces.insert(key.clone(), nonce.clone());
        Ok(())
    }
}

struct LocalDidTransport {
    did: String,
    document: Vec<u8>,
}

impl IdentityTransport for LocalDidTransport {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        Err(IdentityFailure::new(
            IdentityFailureKind::HandleNotFound,
            "resolve_handle",
            handle.as_str(),
            "local-pds",
            "handle resolution is unused in demo transport",
        ))
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        if did.as_str() == self.did {
            Ok(ResolutionObservation::new(
                "resolve_did",
                "local-pds",
                self.document.clone(),
                SourceKind::Plc,
            ))
        } else {
            Err(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                did.as_str(),
                "local-pds",
                "unexpected DID",
            ))
        }
    }
}

fn http_call(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let parsed = Url::parse(url).map_err(|err| err.to_string())?;
    let host = parsed.host_str().ok_or("missing host")?;
    let port = parsed.port().unwrap_or(80);
    let addr = format!("{host}:{port}");
    let mut path_and_query = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut stream = TcpStream::connect(&addr).map_err(|err| err.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|err| err.to_string())?;
    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .map_err(|err| err.to_string())?;
    stream.write_all(body).map_err(|err| err.to_string())?;
    stream.flush().map_err(|err| err.to_string())?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|err| err.to_string())?;
    let boundary = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("invalid HTTP response")?;
    let status = std::str::from_utf8(&raw[..boundary])
        .map_err(|err| err.to_string())?
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or("missing HTTP status")?;
    Ok((status, raw[boundary + 4..].to_vec()))
}

fn wait_pds_ready(endpoint: &str) -> Result<(), String> {
    let url = format!("{endpoint}/xrpc/com.atproto.server.describeServer");
    for _ in 0..100 {
        if let Ok((200, _)) = http_call("GET", &url, None, &[]) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    Err(format!("PDS did not become ready at {endpoint}"))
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

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_html(stream: &mut TcpStream, status: u16, reason: &str, body: &str) {
    write_http_response(
        stream,
        status,
        reason,
        &[("Content-Type", "text/html; charset=utf-8")],
        body.as_bytes(),
    );
}

fn read_request_target(stream: &mut TcpStream) -> Option<(String, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).ok()?;
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    Some((method, target))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let admin_password =
        std::env::var("PDS_ADMIN_PASSWORD").unwrap_or_else(|_| DEFAULT_ADMIN_PASSWORD.to_owned());
    let pds_bind: SocketAddr = "127.0.0.1:2583".parse()?;
    let pds = match LocalPdsRuntime::start_with_admin_password(
        LocalPdsLaunch {
            bind: pds_bind,
            storage: LocalPdsStorage::Memory,
        },
        admin_password.clone(),
        neco_atproto_pds::stderr_connection_failure_sink(),
    ) {
        Ok(running) => running,
        Err(_) => LocalPdsRuntime::start_with_admin_password(
            LocalPdsLaunch {
                bind: "127.0.0.1:0".parse()?,
                storage: LocalPdsStorage::Memory,
            },
            admin_password.clone(),
            neco_atproto_pds::stderr_connection_failure_sink(),
        )?,
    };
    let pds_endpoint = pds.endpoint().to_owned();
    wait_pds_ready(&pds_endpoint)?;

    let create_payload = serde_json::to_vec(&json!({
        "handle": DEMO_HANDLE,
        "email": "demo@example.test",
        "password": DEMO_PASSWORD,
    }))?;
    let (status, create_body) = http_call(
        "POST",
        &format!("{pds_endpoint}/xrpc/com.atproto.server.createAccount"),
        Some("application/json"),
        &create_payload,
    )?;
    if status != 200 {
        return Err(format!(
            "failed to create demo account: status={status} body={}",
            String::from_utf8_lossy(&create_body)
        )
        .into());
    }
    let created: Value = serde_json::from_slice(&create_body)?;
    let demo_did = created["did"]
        .as_str()
        .ok_or("createAccount response missing did")?
        .to_owned();

    let create_admin_payload = serde_json::to_vec(&json!({
        "handle": ADMIN_HANDLE,
        "email": "admin@example.test",
        "password": ADMIN_ACCOUNT_PASSWORD,
    }))?;
    let (admin_status, create_admin_body) = http_call(
        "POST",
        &format!("{pds_endpoint}/xrpc/com.atproto.server.createAccount"),
        Some("application/json"),
        &create_admin_payload,
    )?;
    if admin_status != 200 {
        return Err(format!(
            "failed to create admin account: status={admin_status} body={}",
            String::from_utf8_lossy(&create_admin_body)
        )
        .into());
    }
    let created_admin: Value = serde_json::from_slice(&create_admin_body)?;
    let admin_did = created_admin["did"]
        .as_str()
        .ok_or("admin createAccount response missing did")?
        .to_owned();
    pds.grant_admin_did(Did::new(&admin_did)?)?;

    let (doc_status, doc_bytes) =
        http_call("GET", &format!("{pds_endpoint}/{demo_did}"), None, &[])?;
    if doc_status != 200 {
        return Err(format!("failed to fetch local PLC document: status={doc_status}").into());
    }

    let listener = match TcpListener::bind("127.0.0.1:3000") {
        Ok(listener) => listener,
        Err(_) => TcpListener::bind("127.0.0.1:0")?,
    };
    let demo_addr = listener.local_addr()?;
    let demo_origin = format!("http://{demo_addr}");
    let callback_url = neco_atproto::HttpUrl::parse(&format!("{demo_origin}/callback"))?;

    let mut oauth_http = OAuthHttpClient::new(
        OAuthNetwork::Development,
        HostConfiguration {
            request_body_limit: 65536u64.into(),
            response_body_limit: 65536u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
        Duration::from_secs(10),
    )?;
    let mut oauth_store = DemoOAuthStore::default();
    let mut pending_handle: Option<OAuthPendingHandle> = None;

    let mut out = std::io::stdout().lock();
    writeln!(out, "=== neco-atproto Local OAuth 2.0 Demo ===")?;
    writeln!(out, "Open in browser : {demo_origin}/")?;
    writeln!(out, "Local PDS       : {pds_endpoint}")?;
    writeln!(out, "Demo Handle     : {DEMO_HANDLE}")?;
    writeln!(out, "Demo DID        : {demo_did}")?;
    writeln!(out, "Demo Password   : {DEMO_PASSWORD}")?;
    writeln!(out, "Admin Handle    : {ADMIN_HANDLE}")?;
    writeln!(out, "Admin DID       : {admin_did}")?;
    writeln!(out, "Admin Acct Pass : {ADMIN_ACCOUNT_PASSWORD}")?;
    writeln!(out, "Admin Password  : {admin_password}")?;
    writeln!(out, "Press Ctrl+C to stop.")?;
    out.flush()?;
    drop(out);

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let Some((method, target)) = read_request_target(&mut stream) else {
            continue;
        };
        if method != "GET" {
            write_html(&mut stream, 405, "Method Not Allowed", "Method Not Allowed");
            continue;
        }
        let (path, raw_query) = match target.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (target.as_str(), None),
        };

        match path {
            "/" => {
                let html = format!(
                    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>neco-atproto Local OAuth Demo</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:600px;margin:48px auto;padding:0 16px;line-height:1.6;\">\
<h1>neco-atproto Local OAuth 2.0 Demo</h1>\
<p>This demo connects a loopback OAuth client (<code>neco_atproto::oauth</code>) to your local PDS.</p>\
<ul>\
<li><strong>Local PDS:</strong> <code>{}</code></li>\
<li><strong>Demo Handle:</strong> <code>{}</code></li>\
<li><strong>Demo DID:</strong> <code>{}</code></li>\
<li><strong>Demo Password:</strong> <code>{}</code></li>\
</ul>\
<p><a href=\"/start\" style=\"display:inline-block;padding:10px 18px;background:#111;color:#fff;text-decoration:none;border-radius:6px;\">Start OAuth Login</a></p>\
</body></html>",
                    html_escape(&pds_endpoint),
                    html_escape(DEMO_HANDLE),
                    html_escape(&demo_did),
                    html_escape(DEMO_PASSWORD),
                );
                write_html(&mut stream, 200, "OK", &html);
            }
            "/start" => {
                let mut resolver = ResolvingIdentity::new(
                    LocalDidTransport {
                        did: demo_did.clone(),
                        document: doc_bytes.clone(),
                    },
                    ResolutionEnvironment::Public,
                );
                let identity = match Did::new(&demo_did)
                    .map(AtIdentifier::Did)
                    .map_err(|err| err.to_string())
                    .and_then(|id| {
                        resolver
                            .resolve_identity(&id)
                            .map_err(|err| err.to_string())
                    }) {
                    Ok(identity) => identity,
                    Err(err) => {
                        write_html(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &format!("<h1>Identity error</h1><pre>{}</pre>", html_escape(&err)),
                        );
                        continue;
                    }
                };
                let client = match OAuthClient::loopback(
                    callback_url.clone(),
                    vec!["atproto".to_owned(), "transition:generic".to_owned()],
                ) {
                    Ok(client) => client,
                    Err(err) => {
                        write_html(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &format!(
                                "<h1>Client error</h1><pre>{}</pre>",
                                html_escape(&err.to_string())
                            ),
                        );
                        continue;
                    }
                };
                let subject = OAuthLoginSubject {
                    identity,
                    login_hint: DEMO_HANDLE.to_owned(),
                };
                match oauth_begin(
                    &mut oauth_http,
                    &mut oauth_store,
                    subject,
                    client,
                    OAuthExecutionControl::default(),
                ) {
                    Ok(auth) => {
                        pending_handle = Some(auth.pending);
                        write_http_response(
                            &mut stream,
                            302,
                            "Found",
                            &[("Location", auth.authorization_url.as_str())],
                            b"",
                        );
                    }
                    Err(err) => {
                        write_html(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &format!(
                                "<h1>oauth_begin failed</h1><pre>{}</pre>",
                                html_escape(&err.to_string())
                            ),
                        );
                    }
                }
            }
            "/callback" => {
                let Some(handle) = pending_handle.take() else {
                    write_html(
                        &mut stream,
                        400,
                        "Bad Request",
                        "<h1>No pending OAuth flow</h1><p><a href=\"/\">Return home</a></p>",
                    );
                    continue;
                };
                let query = raw_query.unwrap_or("");
                let session = match oauth_complete(
                    &mut oauth_http,
                    &mut oauth_store,
                    &handle,
                    query,
                    OAuthExecutionControl::default(),
                ) {
                    Ok(session) => session,
                    Err(err) => {
                        write_html(
                            &mut stream,
                            400,
                            "Bad Request",
                            &format!(
                                "<h1>oauth_complete failed</h1><pre>{}</pre><p><a href=\"/\">Try again</a></p>",
                                html_escape(&err.to_string())
                            ),
                        );
                        continue;
                    }
                };

                let post_body = match serde_json::to_vec(&json!({
                    "repo": session.binding().did().as_str(),
                    "collection": "app.bsky.feed.post",
                    "record": {
                        "$type": "app.bsky.feed.post",
                        "text": "Created via local OAuth 2.0 + DPoP demo",
                        "createdAt": "2026-12-05T17:00:00Z"
                    }
                })) {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        write_html(&mut stream, 500, "Internal Server Error", &err.to_string());
                        continue;
                    }
                };
                let target_url = match neco_atproto::HttpUrl::parse(&format!(
                    "{pds_endpoint}/xrpc/com.atproto.repo.createRecord"
                )) {
                    Ok(url) => url,
                    Err(err) => {
                        write_html(&mut stream, 500, "Internal Server Error", &err.to_string());
                        continue;
                    }
                };
                let req = match OAuthResourceRequest::new(
                    OAuthNetwork::Development,
                    "POST",
                    target_url,
                    vec![("content-type".to_owned(), "application/json".to_owned())],
                    post_body,
                ) {
                    Ok(req) => req,
                    Err(err) => {
                        write_html(&mut stream, 500, "Internal Server Error", &err.to_string());
                        continue;
                    }
                };
                match oauth_resource(
                    &mut oauth_http,
                    &mut oauth_store,
                    req,
                    OAuthExecutionControl::default(),
                ) {
                    Ok(resp) => {
                        let body_text = String::from_utf8_lossy(&resp.body);
                        let html = format!(
                            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>OAuth + DPoP Success</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px;line-height:1.6;\">\
<h1>OAuth 2.0 + DPoP Record Created</h1>\
<p><strong>Authenticated DID:</strong> <code>{}</code></p>\
<p><strong>HTTP Status:</strong> <code>{}</code></p>\
<p><strong>createRecord Response:</strong></p>\
<pre style=\"background:#f4f4f4;padding:12px;overflow:auto;\">{}</pre>\
<p><a href=\"/refresh\">Test Refresh Token Rotation</a> | <a href=\"/\">Back to Home</a></p>\
</body></html>",
                            html_escape(session.binding().did().as_str()),
                            resp.status,
                            html_escape(&body_text),
                        );
                        write_html(&mut stream, 200, "OK", &html);
                    }
                    Err(err) => {
                        write_html(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &format!(
                                "<h1>createRecord failed</h1><pre>{}</pre>",
                                html_escape(&err.to_string())
                            ),
                        );
                    }
                }
            }
            "/refresh" => {
                match oauth_refresh(
                    &mut oauth_http,
                    &mut oauth_store,
                    OAuthExecutionControl::default(),
                ) {
                    Ok(
                        ExchangeReport::NotChallenged(RefreshExchange::Accepted(refreshed))
                        | ExchangeReport::Retried(RefreshExchange::Accepted(refreshed)),
                    ) => {
                        let html = format!(
                            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Refresh Rotation Success</title></head>\
<body style=\"font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px;line-height:1.6;\">\
<h1>Refresh Token Rotated</h1>\
<p><strong>DID:</strong> <code>{}</code></p>\
<p><strong>Refresh State:</strong> <code>{:?}</code></p>\
<p><a href=\"/refresh\">Rotate Again</a> | <a href=\"/\">Back to Home</a></p>\
</body></html>",
                            html_escape(refreshed.binding().did().as_str()),
                            refreshed.refresh_state(),
                        );
                        write_html(&mut stream, 200, "OK", &html);
                    }
                    Ok(other) => {
                        write_html(
                            &mut stream,
                            400,
                            "Bad Request",
                            &format!(
                                "<h1>oauth_refresh failed</h1><pre>{}</pre><p><a href=\"/\">Back to Home</a></p>",
                                html_escape(&format!("{other:?}"))
                            ),
                        );
                    }
                    Err(err) => {
                        write_html(
                            &mut stream,
                            400,
                            "Bad Request",
                            &format!(
                                "<h1>oauth_refresh failed</h1><pre>{}</pre><p><a href=\"/\">Back to Home</a></p>",
                                html_escape(&err.to_string())
                            ),
                        );
                    }
                }
            }
            _ => {
                write_html(&mut stream, 404, "Not Found", "Not Found");
            }
        }
    }

    pds.stop_handle().request_stop()?;
    pds.join()?;
    Ok(())
}
