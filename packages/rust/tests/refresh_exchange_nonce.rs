// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        oauth_begin, oauth_complete, oauth_refresh, oauth_resource,
        slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
        store::{NonceKey, PendingKey},
        DpopNonce, DpopNonceNamespace, OAuthClient, OAuthExecutionControl, OAuthFailureKind,
        OAuthHttpClient, OAuthLoginSubject, OAuthNetwork, OAuthResourceRequest, OAuthSessionStore,
        OAuthStoreFailure, OAuthStoredBytes,
    },
    refresh_exchange::{
        ChallengeObservation, ExchangeOperation, ExchangeReport, OAuthErrorName, RefreshExchange,
        Rejection, UnknownCause, UnknownFailure,
    },
};
use neco_atproto_core::{AtIdentifier, Did};
use neco_atproto_identity::{
    fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
    ResolutionObservation, ResolvingIdentity, SourceKind,
};
use necoherence::network_effect::HostConfiguration;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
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

#[derive(Clone, Debug)]
struct ObservedHttp {
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct ReplySpec {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ReplySpec {
    fn json(status: u16, nonce: Option<&str>, body: Value) -> Self {
        let mut headers = vec![("content-type".into(), "application/json".into())];
        if let Some(n) = nonce {
            headers.push(("DPoP-Nonce".into(), n.into()));
        }
        Self {
            status,
            headers,
            body: serde_json::to_vec(&body).unwrap(),
        }
    }
}

struct LocalOAuthServer {
    origin: String,
    observed: Arc<Mutex<Vec<ObservedHttp>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl LocalOAuthServer {
    fn start(handler: impl Fn(&str, &ObservedHttp) -> ReplySpec + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let origin_for_thread = origin.clone();
        listener.set_nonblocking(true).unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let join = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let header_end = loop {
                            let n = stream.read(&mut buf).unwrap();
                            if n == 0 {
                                break 0;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        };
                        if header_end == 0 && raw.is_empty() {
                            continue;
                        }
                        let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
                        let mut lines = head.split("\r\n");
                        let mut req_line = lines.next().unwrap_or("").split(' ');
                        let _method = req_line.next().unwrap_or("");
                        let target = req_line.next().unwrap_or("").to_owned();
                        let headers = lines
                            .filter_map(|line| line.split_once(':'))
                            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                            .collect::<BTreeMap<_, _>>();
                        let length = headers
                            .get("content-length")
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        let body_start = header_end + 4;
                        while raw.len() < body_start + length {
                            let n = stream.read(&mut buf).unwrap();
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        let obs = ObservedHttp {
                            target,
                            headers,
                            body: raw[body_start..body_start + length].to_vec(),
                        };
                        obs_clone.lock().unwrap().push(obs.clone());
                        let reply = handler(&origin_for_thread, &obs);
                        let mut wire = format!(
                            "HTTP/1.1 {} Result\r\nContent-Length: {}\r\nConnection: close\r\n",
                            reply.status,
                            reply.body.len()
                        );
                        for (k, v) in reply.headers {
                            wire.push_str(&format!("{k}: {v}\r\n"));
                        }
                        wire.push_str("\r\n");
                        stream.write_all(wire.as_bytes()).unwrap();
                        stream.write_all(&reply.body).unwrap();
                        stream.flush().unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        Self {
            origin,
            observed,
            stop,
            join: Some(join),
        }
    }

    fn observed(&self) -> Vec<ObservedHttp> {
        self.observed.lock().unwrap().clone()
    }
}

impl Drop for LocalOAuthServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn dpop_claims(obs: &ObservedHttp) -> Value {
    let proof = obs.headers.get("dpop").unwrap();
    let payload = proof.split('.').nth(1).unwrap();
    let decoded = neco_base64::decode_url_strict(payload).unwrap();
    serde_json::from_slice(&decoded).unwrap()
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

fn default_metadata_reply(origin: &str, target: &str) -> Option<ReplySpec> {
    if target == "/.well-known/oauth-protected-resource" {
        Some(ReplySpec::json(
            200,
            Some("meta-nonce"),
            json!({
                "resource": origin,
                "authorization_servers": [origin]
            }),
        ))
    } else if target == "/.well-known/oauth-authorization-server" {
        Some(ReplySpec::json(
            200,
            Some("meta-nonce"),
            json!({
                "issuer": origin,
                "authorization_endpoint": format!("{origin}/authorize"),
                "token_endpoint": format!("{origin}/token"),
                "pushed_authorization_request_endpoint": format!("{origin}/par"),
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
            }),
        ))
    } else {
        None
    }
}

fn setup_active_session(
    http: &mut OAuthHttpClient,
    store: &mut MemoryStore,
    origin: &str,
) -> StoredSession {
    let client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:8181/callback").unwrap(),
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
        .append_pair("code", "code-secret")
        .finish();
    oauth_complete(
        http,
        store,
        &auth.pending,
        &query,
        OAuthExecutionControl::default(),
    )
    .unwrap()
}

fn standard_auth_reply(origin: &str, req: &ObservedHttp) -> Option<ReplySpec> {
    if let Some(meta) = default_metadata_reply(origin, &req.target) {
        return Some(meta);
    }
    if req.target == "/par" {
        return Some(ReplySpec::json(
            201,
            Some("par-nonce"),
            json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
        ));
    }
    if req.target == "/token" {
        let body = String::from_utf8_lossy(&req.body);
        if body.contains("grant_type=authorization_code") {
            return Some(ReplySpec::json(
                200,
                Some("tok-nonce"),
                json!({
                    "access_token": "access-0",
                    "token_type": "DPoP",
                    "scope": "atproto",
                    "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                    "refresh_token": "refresh-0"
                }),
            ));
        }
    }
    None
}

#[test]
fn nonce_retry() {
    let refresh_calls = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&refresh_calls);
    let server = LocalOAuthServer::start(move |origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        let mut n = count.lock().unwrap();
        *n += 1;
        if *n == 1 {
            ReplySpec::json(
                400,
                Some("challenge-nonce-1"),
                json!({"error": "use_dpop_nonce"}),
            )
        } else {
            ReplySpec::json(
                200,
                Some("refresh-nonce-2"),
                json!({
                    "access_token": "access-1",
                    "token_type": "DPoP",
                    "scope": "atproto",
                    "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                    "refresh_token": "refresh-1"
                }),
            )
        }
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_active_session(&mut http, &mut store, &server.origin);

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert!(matches!(
        report,
        ExchangeReport::Retried(RefreshExchange::Accepted(_))
    ));
    let token_posts: Vec<_> = server
        .observed()
        .into_iter()
        .filter(|r| {
            r.target == "/token" && String::from_utf8_lossy(&r.body).contains("refresh_token")
        })
        .collect();
    assert_eq!(token_posts.len(), 2);
    assert_eq!(token_posts[0].body, token_posts[1].body);
    assert_eq!(dpop_claims(&token_posts[1])["nonce"], "challenge-nonce-1");
}

#[test]
fn nonce_twice() {
    let server = LocalOAuthServer::start(|origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        ReplySpec::json(
            400,
            Some("always-challenge-nonce"),
            json!({"error": "use_dpop_nonce"}),
        )
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_active_session(&mut http, &mut store, &server.origin);

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.clone().map(|_| ()),
        ExchangeReport::ChallengedAgain(ChallengeObservation {
            status: 400,
            error: Some(OAuthErrorName::UseDpopNonce),
        })
    );
    assert!(report.is_not_sent_equivalent());
    let token_posts = server
        .observed()
        .into_iter()
        .filter(|r| {
            r.target == "/token" && String::from_utf8_lossy(&r.body).contains("refresh_token")
        })
        .count();
    assert_eq!(token_posts, 2);
}

#[test]
fn oauth_refresh_failure_keeps_consumed() {
    let server = LocalOAuthServer::start(|origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        ReplySpec::json(500, None, json!({"error": "server_error"}))
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_active_session(&mut http, &mut store, &server.origin);

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert!(matches!(
        report,
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(_))
    ));
    let second =
        oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap_err();
    assert_eq!(second.kind, OAuthFailureKind::Consumed);
}

#[test]
fn par_nonce_retry() {
    let par_calls = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&par_calls);
    let server = LocalOAuthServer::start(move |origin, req| {
        if let Some(meta) = default_metadata_reply(origin, &req.target) {
            return meta;
        }
        if req.target == "/par" {
            let mut n = count.lock().unwrap();
            *n += 1;
            if *n == 1 {
                return ReplySpec::json(
                    400,
                    Some("par-challenge-nonce"),
                    json!({"error": "use_dpop_nonce"}),
                );
            }
            return ReplySpec::json(
                201,
                Some("par-ok-nonce"),
                json!({"request_uri": "urn:ietf:params:oauth:request_uri:par2", "expires_in": 90}),
            );
        }
        ReplySpec::json(500, None, json!({"error": "unexpected"}))
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    let client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:8181/callback").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let _auth = oauth_begin(
        &mut http,
        &mut store,
        login_subject(&server.origin),
        client,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let par_posts: Vec<_> = server
        .observed()
        .into_iter()
        .filter(|r| r.target == "/par")
        .collect();
    assert_eq!(par_posts.len(), 2);
    assert_eq!(par_posts[0].body, par_posts[1].body);
    assert_eq!(dpop_claims(&par_posts[1])["nonce"], "par-challenge-nonce");
}

#[test]
fn complete_nonce_retry() {
    let tok_calls = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&tok_calls);
    let server = LocalOAuthServer::start(move |origin, req| {
        if let Some(meta) = default_metadata_reply(origin, &req.target) {
            return meta;
        }
        if req.target == "/par" {
            return ReplySpec::json(
                201,
                Some("par-ok-nonce"),
                json!({"request_uri": "urn:ietf:params:oauth:request_uri:par1", "expires_in": 90}),
            );
        }
        let mut n = count.lock().unwrap();
        *n += 1;
        if *n == 1 {
            ReplySpec::json(
                400,
                Some("code-challenge-nonce"),
                json!({"error": "use_dpop_nonce"}),
            )
        } else {
            ReplySpec::json(
                200,
                Some("code-ok-nonce"),
                json!({
                    "access_token": "access-0",
                    "token_type": "DPoP",
                    "scope": "atproto",
                    "sub": "did:plc:abcdefghijklmnopqrstuvwx",
                    "refresh_token": "refresh-0"
                }),
            )
        }
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    let session = setup_active_session(&mut http, &mut store, &server.origin);
    assert_eq!(session.credential().auth_scheme(), "DPoP");
    let token_posts: Vec<_> = server
        .observed()
        .into_iter()
        .filter(|r| r.target == "/token")
        .collect();
    assert_eq!(token_posts.len(), 2);
    assert_eq!(token_posts[0].body, token_posts[1].body);
    assert_eq!(
        dpop_claims(&token_posts[1])["nonce"],
        "code-challenge-nonce"
    );
}

#[test]
fn resource_nonce_retry() {
    let rs_calls = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&rs_calls);
    let server = LocalOAuthServer::start(move |origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        let mut n = count.lock().unwrap();
        *n += 1;
        if *n == 1 {
            let mut reply = ReplySpec::json(
                401,
                Some("rs-challenge-nonce"),
                json!({"error": "use_dpop_nonce"}),
            );
            reply.headers.push((
                "www-authenticate".into(),
                "DPoP error=\"use_dpop_nonce\"".into(),
            ));
            reply
        } else {
            ReplySpec::json(200, Some("rs-ok-nonce"), json!({"ok": true}))
        }
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_active_session(&mut http, &mut store, &server.origin);

    let response = oauth_resource(
        &mut http,
        &mut store,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            neco_atproto::HttpUrl::parse(&format!(
                "{}/xrpc/com.atproto.server.getSession",
                server.origin
            ))
            .unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(response.status, 200);
    let rs_gets: Vec<_> = server
        .observed()
        .into_iter()
        .filter(|r| r.target.starts_with("/xrpc/"))
        .collect();
    assert_eq!(rs_gets.len(), 2);
    assert_eq!(dpop_claims(&rs_gets[1])["nonce"], "rs-challenge-nonce");
}

#[test]
fn non_4xx_without_nonce() {
    let server = LocalOAuthServer::start(|origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        ReplySpec::json(400, None, json!({"error": "invalid_grant"}))
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    let _session = setup_active_session(&mut http, &mut store, &server.origin);
    let auth_nonce_key =
        NonceKey::from_origin_str(&server.origin, DpopNonceNamespace::Authorization).unwrap();
    let res_nonce_key =
        NonceKey::from_origin_str(&server.origin, DpopNonceNamespace::Resource).unwrap();
    let auth_nonce_before = store.read_nonce(&auth_nonce_key).unwrap();
    let res_nonce_before = store.read_nonce(&res_nonce_key).unwrap();

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::Rejected(Rejection {
            status: 400,
            error: Some(OAuthErrorName::InvalidGrant),
        }))
    );
    let token_posts = server
        .observed()
        .into_iter()
        .filter(|r| {
            r.target == "/token" && String::from_utf8_lossy(&r.body).contains("refresh_token")
        })
        .count();
    assert_eq!(token_posts, 1);

    assert_eq!(
        store.read_nonce(&auth_nonce_key).unwrap(),
        auth_nonce_before
    );
    assert_eq!(store.read_nonce(&res_nonce_key).unwrap(), res_nonce_before);
}

#[test]
fn server_5xx() {
    for status in [500u16, 502u16] {
        let server = LocalOAuthServer::start(move |origin, req| {
            if let Some(reply) = standard_auth_reply(origin, req) {
                return reply;
            }
            ReplySpec::json(status, None, json!({"error": "server_error"}))
        });
        let mut http = http_client();
        let mut store = MemoryStore::default();
        setup_active_session(&mut http, &mut store, &server.origin);

        let report =
            oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
        assert_eq!(
            report.map(|_| ()),
            ExchangeReport::NotChallenged(RefreshExchange::Unknown(UnknownFailure {
                operation: ExchangeOperation::OAuthRefresh,
                cause: UnknownCause::ServerErrorStatus(status),
            }))
        );
        let token_posts = server
            .observed()
            .into_iter()
            .filter(|r| {
                r.target == "/token" && String::from_utf8_lossy(&r.body).contains("refresh_token")
            })
            .count();
        assert_eq!(token_posts, 1);
    }
}

#[test]
fn challenge_without_nonce() {
    let server = LocalOAuthServer::start(|origin, req| {
        if let Some(reply) = standard_auth_reply(origin, req) {
            return reply;
        }
        ReplySpec::json(400, None, json!({"error": "use_dpop_nonce"}))
    });
    let mut http = http_client();
    let mut store = MemoryStore::default();
    setup_active_session(&mut http, &mut store, &server.origin);

    let report = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::Rejected(Rejection {
            status: 400,
            error: Some(OAuthErrorName::UseDpopNonce),
        }))
    );
    let token_posts = server
        .observed()
        .into_iter()
        .filter(|r| {
            r.target == "/token" && String::from_utf8_lossy(&r.body).contains("refresh_token")
        })
        .count();
    assert_eq!(token_posts, 1);
}
