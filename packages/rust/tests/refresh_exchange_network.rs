// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        oauth_begin, oauth_complete, oauth_refresh,
        slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
        store::{NonceKey, PendingKey},
        DpopNonce, OAuthClient, OAuthExecutionControl, OAuthHttpClient, OAuthLoginSubject,
        OAuthNetwork, OAuthSessionStore, OAuthStoreFailure, OAuthStoredBytes,
    },
    refresh_exchange::{
        ExchangeOperation, ExchangeReport, NotSentCause, NotSentFailure, RefreshExchange,
        UnknownCause, UnknownFailure,
    },
    Client, RouteRole, RouteSelection,
};
use neco_atproto_core::{AtIdentifier, Did};
use neco_atproto_identity::{
    fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
    ResolutionObservation, ResolvingIdentity, SourceKind,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::network_effect::HostConfiguration;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

struct MemoryStore {
    pending: BTreeMap<PendingKey, OAuthStoredBytes>,
    active: Versioned<Occupant>,
    nonces: BTreeMap<NonceKey, DpopNonce>,
}

impl Default for MemoryStore {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
            nonces: BTreeMap::new(),
        }
    }
}

impl OAuthSessionStore for MemoryStore {
    fn load(&mut self, k: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.pending.get(k).cloned())
    }
    fn save(&mut self, k: &PendingKey, b: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
        self.pending.insert(k.clone(), b.clone());
        Ok(())
    }
    fn remove(&mut self, k: &PendingKey) -> Result<(), OAuthStoreFailure> {
        self.pending.remove(k);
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

fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let len = head
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while raw.len() < body_start + len {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn write_json_reply(
    stream: &mut TcpStream,
    status: u16,
    close: bool,
    nonce: Option<&str>,
    body: &Value,
) {
    let encoded = serde_json::to_vec(body).unwrap();
    let conn = if close { "close" } else { "keep-alive" };
    let mut wire = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn}\r\n",
        encoded.len()
    );
    if let Some(n) = nonce {
        wire.push_str(&format!("DPoP-Nonce: {n}\r\n"));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).unwrap();
    stream.write_all(&encoded).unwrap();
    stream.flush().unwrap();
}

fn http_client() -> OAuthHttpClient {
    OAuthHttpClient::new(
        OAuthNetwork::Development,
        HostConfiguration {
            request_body_limit: 65536u64.into(),
            response_body_limit: 65536u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
        Duration::from_secs(2),
    )
    .unwrap()
}

fn login_subject(origin: &str) -> OAuthLoginSubject {
    let did = Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
    let doc = json!({
        "id": did.as_str(),
        "service": [{
            "id": format!("{}#atproto_pds", did.as_str()),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": origin
        }]
    });
    let mut resolver = ResolvingIdentity::new(
        FixtureIdentityTransport::new(
            BTreeMap::new(),
            BTreeMap::from([(
                did.as_str().into(),
                Ok(ResolutionObservation::new(
                    "resolve",
                    "fixture",
                    serde_json::to_vec(&doc).unwrap(),
                    SourceKind::Fixture,
                )),
            )]),
        ),
        ResolutionEnvironment::Development,
    );
    OAuthLoginSubject {
        identity: resolver.resolve_identity(&AtIdentifier::Did(did)).unwrap(),
        login_hint: "did:plc:abcdefghijklmnopqrstuvwx".into(),
    }
}

fn metadata_json(auth_origin: &str, token_url: &str) -> Value {
    json!({
        "issuer": auth_origin,
        "authorization_endpoint": format!("{auth_origin}/authorize"),
        "token_endpoint": token_url,
        "pushed_authorization_request_endpoint": format!("{auth_origin}/par"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["atproto"],
        "authorization_response_iss_parameter_supported": true,
        "require_pushed_authorization_requests": true,
        "client_id_metadata_document_supported": true,
        "dpop_signing_alg_values_supported": ["ES256"]
    })
}

fn setup_session(http: &mut OAuthHttpClient, store: &mut MemoryStore, origin: &str) {
    let client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:8181/cb").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let auth = oauth_begin(
        http,
        store,
        login_subject(origin),
        client,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let pending: Value = serde_json::from_slice(
        store
            .load(auth.pending.store_key())
            .unwrap()
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", pending["state"].as_str().unwrap())
        .append_pair("iss", pending["issuer"].as_str().unwrap())
        .append_pair("code", "code-1")
        .finish();
    oauth_complete(
        http,
        store,
        &auth.pending,
        &query,
        OAuthExecutionControl::default(),
    )
    .unwrap();
}

#[test]
fn closed_port() {
    let token_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_token_port = token_listener.local_addr().unwrap().port();
    drop(token_listener);

    let meta_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let meta_origin = format!("http://{}", meta_listener.local_addr().unwrap());
    let closed_ep = format!("http://127.0.0.1:{closed_token_port}/token");
    let meta_origin_clone = meta_origin.clone();
    let phase = Arc::new(AtomicUsize::new(0));
    let phase_clone = Arc::clone(&phase);
    let meta_stop = Arc::new(AtomicBool::new(false));
    let meta_stop_clone = Arc::clone(&meta_stop);
    meta_listener.set_nonblocking(true).unwrap();
    let meta_thread = thread::spawn(move || {
        while !meta_stop_clone.load(Ordering::SeqCst) {
            match meta_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let Some(req) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let target = req.lines().next().unwrap_or("");
                    if target.contains("/.well-known/oauth-protected-resource") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({"resource": meta_origin_clone, "authorization_servers": [meta_origin_clone]}),
                        );
                    } else if target.contains("/.well-known/oauth-authorization-server") {
                        let tok = if phase_clone.load(Ordering::SeqCst) == 0 {
                            format!("{meta_origin_clone}/token")
                        } else {
                            closed_ep.clone()
                        };
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &metadata_json(&meta_origin_clone, &tok),
                        );
                    } else if target.contains("/par") {
                        write_json_reply(
                            &mut stream,
                            201,
                            true,
                            Some("n0"),
                            &json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
                        );
                    } else if target.contains("/token") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({
                                "access_token": "acc0",
                                "token_type": "DPoP",
                                "scope": "atproto",
                                "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                                "refresh_token": "ref0"
                            }),
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });

    let mut http3 = http_client();
    let mut store3 = MemoryStore::default();
    setup_session(&mut http3, &mut store3, &meta_origin);
    phase.store(1, Ordering::SeqCst);

    let report = oauth_refresh(&mut http3, &mut store3, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::OAuthRefresh,
            cause: NotSentCause::ConnectFailed,
        }))
    );
    let second = oauth_refresh(&mut http3, &mut store3, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        second.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::OAuthRefresh,
            cause: NotSentCause::ConnectFailed,
        }))
    );

    meta_stop.store(true, Ordering::SeqCst);
    meta_thread.join().unwrap();
}

#[test]
fn drop_after_request() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let origin_clone = origin.clone();
    let post_seen = Arc::new(AtomicUsize::new(0));
    let post_seen_clone = Arc::clone(&post_seen);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    listener.set_nonblocking(true).unwrap();
    let thread = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let Some(req) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let target = req.lines().next().unwrap_or("");
                    if target.contains("/.well-known/oauth-protected-resource") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({"resource": origin_clone, "authorization_servers": [origin_clone]}),
                        );
                    } else if target.contains("/.well-known/oauth-authorization-server") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &metadata_json(&origin_clone, &format!("{origin_clone}/token")),
                        );
                    } else if target.contains("/par") {
                        write_json_reply(
                            &mut stream,
                            201,
                            true,
                            Some("n0"),
                            &json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
                        );
                    } else if target.contains("/token")
                        && req.contains("grant_type=authorization_code")
                    {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({
                                "access_token": "acc0",
                                "token_type": "DPoP",
                                "scope": "atproto",
                                "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                                "refresh_token": "ref0"
                            }),
                        );
                    } else if target.contains("/token") && req.contains("grant_type=refresh_token")
                    {
                        post_seen_clone.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });

    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_session(&mut http, &mut store, &origin);

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::OAuthRefresh,
            cause: UnknownCause::TransportFailed,
        }))
    );
    assert_eq!(post_seen.load(Ordering::SeqCst), 1);

    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();
}

#[test]
fn transport_resend() {
    let oauth_503_posts = Arc::new(AtomicUsize::new(0));
    let oauth_503_clone = Arc::clone(&oauth_503_posts);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let origin_clone = origin.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let Some(req) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let target = req.lines().next().unwrap_or("");
                    if target.contains("/.well-known/oauth-protected-resource") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({"resource": origin_clone, "authorization_servers": [origin_clone]}),
                        );
                    } else if target.contains("/.well-known/oauth-authorization-server") {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &metadata_json(&origin_clone, &format!("{origin_clone}/token")),
                        );
                    } else if target.contains("/par") {
                        write_json_reply(
                            &mut stream,
                            201,
                            true,
                            Some("n0"),
                            &json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
                        );
                    } else if target.contains("/token")
                        && req.contains("grant_type=authorization_code")
                    {
                        write_json_reply(
                            &mut stream,
                            200,
                            true,
                            Some("n0"),
                            &json!({
                                "access_token": "acc0",
                                "token_type": "DPoP",
                                "scope": "atproto",
                                "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                                "refresh_token": "ref0"
                            }),
                        );
                    } else if target.contains("/token") && req.contains("grant_type=refresh_token")
                    {
                        oauth_503_clone.fetch_add(1, Ordering::SeqCst);
                        let body = b"{\"error\":\"temporarily_unavailable\"}";
                        let wire = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        stream.write_all(wire.as_bytes()).unwrap();
                        stream.write_all(body).unwrap();
                        stream.flush().unwrap();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_session(&mut http, &mut store, &origin);
    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::OAuthRefresh,
            cause: UnknownCause::ServerErrorStatus(503),
        }))
    );
    assert_eq!(oauth_503_posts.load(Ordering::SeqCst), 1);
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();

    let xrpc_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let xrpc_endpoint = format!("http://{}", xrpc_listener.local_addr().unwrap());
    let xrpc_count = Arc::new(AtomicUsize::new(0));
    let xrpc_count_clone = Arc::clone(&xrpc_count);
    let xrpc_thread = thread::spawn(move || {
        let (mut stream, _) = xrpc_listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        xrpc_count_clone.fetch_add(1, Ordering::SeqCst);
        let body = b"{\"error\":\"ServiceUnavailable\"}";
        let wire = format!(
            "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(wire.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
    });
    let sdk_client = Client::new().unwrap();
    let route = RouteSelection::new(&xrpc_endpoint, RouteRole::PdsAccount).unwrap();
    let session = StoredSession::bearer(
        Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
        neco_atproto::HttpUrl::parse(&xrpc_endpoint).unwrap(),
        "acc".into(),
        Some("ref".into()),
    )
    .unwrap();
    let mut adapter = HttpHostAdapter::new(
        &xrpc_endpoint,
        "test",
        neco_atproto::xrpc_http_configuration(),
    );
    let xrpc_503 = sdk_client.refresh_session_exchange(route, &mut adapter, &session);
    assert_eq!(
        xrpc_503.map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::ServerErrorStatus(503),
        })
    );
    xrpc_thread.join().unwrap();
    assert_eq!(xrpc_count.load(Ordering::SeqCst), 1);

    let ka_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ka_origin = format!("http://{}", ka_listener.local_addr().unwrap());
    let ka_origin_clone = ka_origin.clone();
    let ka_refresh_posts = Arc::new(AtomicUsize::new(0));
    let ka_refresh_posts_clone = Arc::clone(&ka_refresh_posts);
    let ka_stop = Arc::new(AtomicBool::new(false));
    let ka_stop_clone = Arc::clone(&ka_stop);
    ka_listener.set_nonblocking(true).unwrap();
    let ka_server = thread::spawn(move || {
        while !ka_stop_clone.load(Ordering::SeqCst) {
            match ka_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    while let Some(req) = read_http_request(&mut stream) {
                        let target = req.lines().next().unwrap_or("");
                        if target.contains("/.well-known/oauth-protected-resource") {
                            write_json_reply(
                                &mut stream,
                                200,
                                false,
                                Some("n0"),
                                &json!({"resource": ka_origin_clone, "authorization_servers": [ka_origin_clone]}),
                            );
                        } else if target.contains("/.well-known/oauth-authorization-server") {
                            write_json_reply(
                                &mut stream,
                                200,
                                false,
                                Some("n0"),
                                &metadata_json(
                                    &ka_origin_clone,
                                    &format!("{ka_origin_clone}/token"),
                                ),
                            );
                        } else if target.contains("/par") {
                            write_json_reply(
                                &mut stream,
                                201,
                                false,
                                Some("n0"),
                                &json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
                            );
                        } else if target.contains("/token")
                            && req.contains("grant_type=authorization_code")
                        {
                            write_json_reply(
                                &mut stream,
                                200,
                                false,
                                Some("n0"),
                                &json!({
                                    "access_token": "acc0",
                                    "token_type": "DPoP",
                                    "scope": "atproto",
                                    "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                                    "refresh_token": "ref0"
                                }),
                            );
                        } else if target.contains("/token")
                            && req.contains("grant_type=refresh_token")
                        {
                            ka_refresh_posts_clone.fetch_add(1, Ordering::SeqCst);
                            drop(stream);
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });
    let mut http_ka = http_client();
    let mut store_ka = MemoryStore::default();
    setup_session(&mut http_ka, &mut store_ka, &ka_origin);
    let report_ka = oauth_refresh(
        &mut http_ka,
        &mut store_ka,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert!(matches!(
        report_ka,
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(_))
    ));
    assert_eq!(ka_refresh_posts.load(Ordering::SeqCst), 1);
    ka_stop.store(true, Ordering::SeqCst);
    ka_server.join().unwrap();

    let xrpc_ka_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let xrpc_ka_endpoint = format!("http://{}", xrpc_ka_listener.local_addr().unwrap());
    let xrpc_ka_count = Arc::new(AtomicUsize::new(0));
    let xrpc_ka_count_clone = Arc::clone(&xrpc_ka_count);
    let xrpc_ka_thread = thread::spawn(move || {
        let (mut stream, _) = xrpc_ka_listener.accept().unwrap();
        let _ = read_http_request(&mut stream);
        write_json_reply(
            &mut stream,
            200,
            false,
            None,
            &json!({
                "did": "did:plc:abcdefghijklmnopqrstuvwx",
                "handle": "alice.test",
                "accessJwt": "acc-1",
                "refreshJwt": "ref-1"
            }),
        );
        xrpc_ka_listener.set_nonblocking(true).unwrap();
        if let Some(_req2) = read_http_request(&mut stream) {
            xrpc_ka_count_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        } else if let Ok((mut s2, _)) = xrpc_ka_listener.accept() {
            if read_http_request(&mut s2).is_some() {
                xrpc_ka_count_clone.fetch_add(1, Ordering::SeqCst);
            }
            drop(s2);
        }
    });
    let mut xrpc_ka_adapter = HttpHostAdapter::new(
        &xrpc_ka_endpoint,
        "test",
        neco_atproto::xrpc_http_configuration(),
    );
    let xrpc_ka_route = RouteSelection::new(&xrpc_ka_endpoint, RouteRole::PdsAccount).unwrap();
    let xrpc_ka_session = StoredSession::bearer(
        Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
        neco_atproto::HttpUrl::parse(&xrpc_ka_endpoint).unwrap(),
        "acc0".into(),
        Some("ref0".into()),
    )
    .unwrap();
    let first = sdk_client.refresh_session_exchange(
        xrpc_ka_route.clone(),
        &mut xrpc_ka_adapter,
        &xrpc_ka_session,
    );
    let RefreshExchange::Accepted(next_session) = first else {
        panic!("expected first refresh Accepted, got {first:?}");
    };
    let second =
        sdk_client.refresh_session_exchange(xrpc_ka_route, &mut xrpc_ka_adapter, &next_session);
    assert_eq!(
        second.map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::TransportFailed,
        })
    );
    xrpc_ka_thread.join().unwrap();
    assert_eq!(xrpc_ka_count.load(Ordering::SeqCst), 1);
}
