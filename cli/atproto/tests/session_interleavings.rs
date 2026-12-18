// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

#![cfg(feature = "session-barrier")]

use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        slot::{ConsumePurpose, ConsumeRejection, Occupant, RefreshConsumer, SessionRevision},
        OAuthNetwork, OAuthSessionStore, OAuthStoredBytes,
    },
};
use neco_atproto_cli::session_store::FileSessionStore;
use neco_atproto_core::Did;
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const TEST_OAUTH_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWAxfsUN2m47cihNGx1ju88NGvVB-dJBE1ttLXmIU-OehRANCAAQBaFJJtD4LvVXRThps-JM9zeLSxSKiZOIE2R3pJiKDQF5xtOrMjjeAvRGIzBliiXb3tkuSarNGB2w1_4EmrmSk";

struct MockRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl MockResponse {
    fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.into(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

struct MockServer {
    endpoint: String,
    requests: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockServer {
    fn start<F>(handler: F) -> Self
    where
        F: FnMut(&MockRequest, &Arc<AtomicBool>) -> MockResponse + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let req_log = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let mut handler = handler;
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !stop_flag.load(Ordering::SeqCst) && Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        if let Some(req) = read_http_request(&mut stream) {
                            req_log
                                .lock()
                                .unwrap()
                                .push((req.method.clone(), req.target.clone()));
                            let resp = handler(&req, &stop_flag);
                            write_http_response(&mut stream, &resp);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            endpoint,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<(String, String)> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<MockRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            }
            Err(_) => return None,
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut headers = BTreeMap::new();
    let mut len = 0usize;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            if lower == "content-length" {
                len = val.parse().unwrap_or(0);
            }
            headers.insert(lower, val);
        }
    }
    let body_start = header_end + 4;
    while raw.len() < body_start + len {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    let body = raw[body_start..raw.len().min(body_start + len)].to_vec();
    Some(MockRequest {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response(stream: &mut TcpStream, resp: &MockResponse) {
    let mut head = format!("HTTP/1.1 {} Response\r\n", resp.status);
    for (name, value) in &resp.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp.body.len(),
        resp.body
    ));
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.flush();
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn spawn(
        home_dir: &Path,
        args: &[&str],
        barrier_dir: Option<&Path>,
        barrier_point: Option<&str>,
        stdin_data: Option<&[u8]>,
    ) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_neco-atproto-cli"));
        cmd.args(args)
            .env("XDG_CONFIG_HOME", home_dir)
            .env("XDG_STATE_HOME", home_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        if let Some(dir) = barrier_dir {
            cmd.env("NECO_ATPROTO_BARRIER_DIR", dir);
        }
        if let Some(point) = barrier_point {
            cmd.env("NECO_ATPROTO_BARRIER_POINT", point);
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = stdin_data {
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(data).unwrap();
                let _ = stdin.flush();
            }
        }
        Self { child: Some(child) }
    }

    fn wait_with_timeout(&mut self, limit: Duration) -> Output {
        let mut child = self.child.take().expect("child already consumed");
        let deadline = Instant::now() + limit;
        loop {
            match child.try_wait().unwrap() {
                Some(_) => return child.wait_with_output().unwrap(),
                None => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("child process timed out after {limit:?}");
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn take_stdout(&mut self) -> std::process::ChildStdout {
        self.child
            .as_mut()
            .expect("child present")
            .stdout
            .take()
            .expect("stdout piped")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn state_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("necosystems/neco-atproto/cli")
}

fn configure_endpoints(home_dir: &Path, endpoint: &str) {
    let config_path = home_dir.join("necosystems/neco-atproto/config.json");
    fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    let content = serde_json::json!({
        "pds-endpoint": endpoint,
        "appview-endpoint": endpoint,
        "plc-directory": endpoint,
        "confirm-post": false
    });
    fs::write(&config_path, serde_json::to_vec(&content).unwrap()).unwrap();
}

fn wait_for_reached(barrier_dir: &Path, point: &str) {
    let path = barrier_dir.join(format!("{point}.reached"));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for barrier {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn release_barrier(barrier_dir: &Path, point: &str) {
    fs::create_dir_all(barrier_dir).unwrap();
    fs::write(barrier_dir.join(format!("{point}.release")), b"release\n").unwrap();
}

fn read_active_json(home_dir: &Path) -> serde_json::Value {
    let bytes = fs::read(state_dir(home_dir).join("active.json")).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn write_bearer_session(
    home_dir: &Path,
    endpoint: &str,
    access: &str,
    refresh: Option<&str>,
) -> SessionRevision {
    let mut store = FileSessionStore::new(state_dir(home_dir));
    let session = StoredSession::bearer(
        Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
        neco_atproto::HttpUrl::parse(endpoint).unwrap(),
        access.into(),
        refresh.map(str::to_owned),
    )
    .unwrap();
    let rev = store.read_active().unwrap().revision;
    store
        .replace_active(rev, Occupant::Session(session))
        .unwrap()
}

fn did_doc_response(did: &str, endpoint: &str) -> MockResponse {
    let doc = serde_json::json!({
        "id": did,
        "alsoKnownAs": ["at://account.test"],
        "service": [{
            "id": format!("{did}#atproto_pds"),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": endpoint
        }]
    });
    MockResponse::json(200, doc.to_string())
}

fn handle_identity_request(req: &MockRequest, endpoint: &str) -> Option<MockResponse> {
    if req.method == "GET"
        && (req.target == "/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
            || req.target == "/did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa")
    {
        return Some(did_doc_response(
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
            endpoint,
        ));
    }
    if req.method == "GET"
        && req
            .target
            .starts_with("/xrpc/com.atproto.identity.resolveHandle")
    {
        return Some(MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        ));
    }
    None
}

const LOGIN_GOAL_INPUT: &str =
    r#"operation.input={"identifier":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","password":"secret-pw"}"#;

#[test]
fn logout_login_aba() {
    let server = MockServer::start(|req, _| {
        if let Some(resp) = handle_identity_request(
            req,
            &format!(
                "http://{}",
                req.headers
                    .get("host")
                    .map(String::as_str)
                    .unwrap_or("127.0.0.1")
            ),
        ) {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/xrpc/com.atproto.server.deleteSession") => MockResponse::json(200, ""),
            ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
                200,
                r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-aba-2","refreshJwt":"ref-aba-2"}"#,
            ),
            _ => MockResponse::json(404, "{}"),
        }
    });
    let home = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    let r_before_logout =
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

    let mut logout_child = ChildGuard::spawn(home.path(), &["logout"], None, None, None);
    let out1 = logout_child.wait_with_timeout(Duration::from_secs(30));
    assert_eq!(
        out1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let mut login_child = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        None,
        None,
        None,
    );
    let out2 = login_child.wait_with_timeout(Duration::from_secs(30));
    assert_eq!(
        out2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let mut store = FileSessionStore::new(state_dir(home.path()));
    let outcome = store
        .consume(
            r_before_logout,
            ConsumePurpose::Logout { force: false },
            Duration::from_secs(5),
        )
        .unwrap();
    assert!(matches!(
        outcome,
        neco_atproto::oauth::slot::ConsumeOutcome::Rejected(ConsumeRejection::Superseded { .. })
    ));

    let current = store.read_active().unwrap();
    assert_eq!(current.revision.epoch, r_before_logout.epoch);
    assert!(current.revision.revision > r_before_logout.revision);
    let json = read_active_json(home.path());
    assert_eq!(json["session"]["credential"]["access"], "acc-aba-2");

    let barrier = tempfile::tempdir().unwrap();
    let r_pre = store.read_active().unwrap().revision;
    let mut paused_login = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        Some(barrier.path()),
        Some("login.before-write"),
        None,
    );
    wait_for_reached(barrier.path(), "login.before-write");

    let mut logout2 = ChildGuard::spawn(home.path(), &["logout"], None, None, None);
    assert_eq!(
        logout2
            .wait_with_timeout(Duration::from_secs(30))
            .status
            .code(),
        Some(0)
    );
    let mut login2 = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        None,
        None,
        None,
    );
    assert_eq!(
        login2
            .wait_with_timeout(Duration::from_secs(30))
            .status
            .code(),
        Some(0)
    );

    release_barrier(barrier.path(), "login.before-write");
    let stale_login_out = paused_login.wait_with_timeout(Duration::from_secs(30));
    assert_ne!(stale_login_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&stale_login_out.stderr).contains("superseded"));
    assert!(store.read_active().unwrap().revision.revision > r_pre.revision);
}

#[test]
fn login_refresh_both_orders() {
    {
        let server = MockServer::start(|req, _| {
            let host = req
                .headers
                .get("host")
                .map(String::as_str)
                .unwrap_or("127.0.0.1");
            let endpoint = format!("http://{host}");
            if let Some(resp) = handle_identity_request(req, &endpoint) {
                return resp;
            }
            match (req.method.as_str(), req.target.as_str()) {
                ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-login","refreshJwt":"ref-login"}"#,
                ),
                ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
                    if req.headers.get("authorization").map(String::as_str)
                        == Some("Bearer acc-refreshed")
                    {
                        MockResponse::json(
                            200,
                            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
                        )
                    } else {
                        MockResponse::json(400, r#"{"error":"ExpiredToken","message":"expired"}"#)
                    }
                }
                ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-refreshed","refreshJwt":"ref-refreshed"}"#,
                ),
                _ => MockResponse::json(404, "{}"),
            }
        });
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut login_child = ChildGuard::spawn(
            home.path(),
            &[
                "goal",
                "com.atproto.server.createSession",
                "--input",
                LOGIN_GOAL_INPUT,
            ],
            Some(barrier.path()),
            Some("login.before-write"),
            None,
        );
        wait_for_reached(barrier.path(), "login.before-write");

        let mut refresh_child = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
        let refresh_out = refresh_child.wait_with_timeout(Duration::from_secs(30));
        assert_eq!(
            refresh_out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&refresh_out.stderr)
        );

        release_barrier(barrier.path(), "login.before-write");
        let login_out = login_child.wait_with_timeout(Duration::from_secs(30));
        assert_ne!(login_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&login_out.stderr).contains("superseded"));
        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["access"],
            "acc-refreshed"
        );
    }

    {
        let server = MockServer::start(|req, _| {
            let host = req
                .headers
                .get("host")
                .map(String::as_str)
                .unwrap_or("127.0.0.1");
            let endpoint = format!("http://{host}");
            if let Some(resp) = handle_identity_request(req, &endpoint) {
                return resp;
            }
            match (req.method.as_str(), req.target.as_str()) {
                ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-login-wins","refreshJwt":"ref-login-wins"}"#,
                ),
                ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
                    MockResponse::json(400, r#"{"error":"ExpiredToken","message":"expired"}"#)
                }
                ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-refresh-loses","refreshJwt":"ref-refresh-loses"}"#,
                ),
                _ => MockResponse::json(404, "{}"),
            }
        });
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut refresh_child = ChildGuard::spawn(
            home.path(),
            &["profile"],
            Some(barrier.path()),
            Some("session.consume.before-send"),
            None,
        );
        wait_for_reached(barrier.path(), "session.consume.before-send");

        let mut login_child = ChildGuard::spawn(
            home.path(),
            &[
                "goal",
                "com.atproto.server.createSession",
                "--input",
                LOGIN_GOAL_INPUT,
            ],
            None,
            None,
            None,
        );
        let login_out = login_child.wait_with_timeout(Duration::from_secs(30));
        assert_eq!(
            login_out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&login_out.stderr)
        );

        release_barrier(barrier.path(), "session.consume.before-send");
        let refresh_out = refresh_child.wait_with_timeout(Duration::from_secs(30));
        assert_ne!(refresh_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&refresh_out.stderr).contains("superseded"));
        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["access"],
            "acc-login-wins"
        );
    }
}

fn oauth_as_metadata(endpoint: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": endpoint,
        "authorization_endpoint": format!("{endpoint}/authorize"),
        "token_endpoint": format!("{endpoint}/token"),
        "pushed_authorization_request_endpoint": format!("{endpoint}/par"),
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

fn write_oauth_session(home_dir: &Path, endpoint: &str, access: &str, refresh: &str) {
    let wire = serde_json::json!({
        "schema": 2,
        "epoch": "00000000000000000000000000000001",
        "revision": 1,
        "session": {
            "did": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
            "resource": endpoint,
            "credential": {
                "kind": "OAuthDpop",
                "network": "Development",
                "issuer": endpoint,
                "client_id": "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcallback&scope=atproto",
                "redirect_uri": "http://127.0.0.1:9999/callback",
                "scope": ["atproto"],
                "key": TEST_OAUTH_KEY,
                "access": access,
                "refresh": { "state": "Available", "token": refresh }
            }
        }
    });
    let bytes = OAuthStoredBytes::from_bytes(serde_json::to_vec(&wire).unwrap()).unwrap();
    let session = StoredSession::decode(OAuthNetwork::Development, &bytes).unwrap();
    let mut store = FileSessionStore::new(state_dir(home_dir));
    let rev = store.read_active().unwrap().revision;
    store
        .replace_active(rev, Occupant::Session(session))
        .unwrap();
}

#[test]
fn complete_superseded_by_refresh() {
    let par_params: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
    let par_params_clone = Arc::clone(&par_params);

    let server = MockServer::start(move |req, _| {
        let host = req
            .headers
            .get("host")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let endpoint = format!("http://{host}");
        if let Some(resp) = handle_identity_request(req, &endpoint) {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource") => MockResponse::json(
                200,
                serde_json::json!({
                    "resource": endpoint,
                    "authorization_servers": [endpoint]
                })
                .to_string(),
            ),
            ("GET", "/.well-known/oauth-authorization-server") => {
                MockResponse::json(200, oauth_as_metadata(&endpoint).to_string())
            }
            ("POST", "/par") => {
                let mut state = String::new();
                let mut redirect_uri = String::new();
                for (k, v) in url::form_urlencoded::parse(&req.body) {
                    if k == "state" {
                        state = v.into_owned();
                    } else if k == "redirect_uri" {
                        redirect_uri = v.into_owned();
                    }
                }
                *par_params_clone.lock().unwrap() = Some((state, redirect_uri));
                MockResponse::json(
                    201,
                    r#"{"request_uri":"urn:ietf:params:oauth:request_uri:req-1","expires_in":600}"#,
                )
                .with_header("DPoP-Nonce", "par-nonce-1")
            }
            ("POST", "/token") => {
                let body_str = String::from_utf8_lossy(&req.body);
                if body_str.contains("grant_type=refresh_token") {
                    MockResponse::json(
                        200,
                        r#"{"access_token":"oauth-refreshed-acc","refresh_token":"oauth-refreshed-ref","token_type":"DPoP","scope":"atproto","sub":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","expires_in":3600}"#,
                    )
                    .with_header("DPoP-Nonce", "token-nonce-refresh")
                } else {
                    MockResponse::json(
                        200,
                        r#"{"access_token":"oauth-complete-acc","refresh_token":"oauth-complete-ref","token_type":"DPoP","scope":"atproto","sub":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","expires_in":3600}"#,
                    )
                    .with_header("DPoP-Nonce", "token-nonce-complete")
                }
            }
            ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
                if req.headers.get("authorization").map(String::as_str)
                    == Some("DPoP oauth-refreshed-acc")
                {
                    MockResponse::json(
                        200,
                        r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
                    )
                    .with_header("DPoP-Nonce", "resource-nonce-1")
                } else {
                    MockResponse::json(401, r#"{"error":"invalid_token"}"#)
                        .with_header("WWW-Authenticate", r#"DPoP error="invalid_token""#)
                }
            }
            _ => MockResponse::json(404, "{}"),
        }
    });

    let home = tempfile::tempdir().unwrap();
    let barrier = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    write_oauth_session(
        home.path(),
        &server.endpoint,
        "oauth-old-acc",
        "oauth-old-ref",
    );

    let mut login_child = ChildGuard::spawn(
        home.path(),
        &["login", "account.test", "--no-browser"],
        Some(barrier.path()),
        Some("login.before-write"),
        None,
    );
    let stdout = login_child.take_stdout();
    let mut reader = BufReader::new(stdout);
    let mut auth_line = String::new();
    reader.read_line(&mut auth_line).unwrap();
    assert!(auth_line.starts_with("authorization_url="), "{auth_line}");

    let (state, redirect_uri) = par_params.lock().unwrap().clone().unwrap();
    let redirect = url::Url::parse(&redirect_uri).unwrap();
    let callback_addr = format!(
        "{}:{}",
        redirect.host_str().unwrap(),
        redirect.port().unwrap()
    );
    let mut cb_stream = TcpStream::connect(callback_addr).unwrap();
    cb_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", &state)
        .append_pair("iss", &server.endpoint)
        .append_pair("code", "auth-code-1")
        .finish();
    write!(
        cb_stream,
        "GET /callback?{query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut cb_resp = String::new();
    let _ = cb_stream.read_to_string(&mut cb_resp);

    wait_for_reached(barrier.path(), "login.before-write");

    let mut refresh_child = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
    let refresh_out = refresh_child.wait_with_timeout(Duration::from_secs(30));
    assert_eq!(
        refresh_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&refresh_out.stderr)
    );

    release_barrier(barrier.path(), "login.before-write");
    let complete_out = login_child.wait_with_timeout(Duration::from_secs(30));
    assert_ne!(complete_out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&complete_out.stderr).contains("Superseded"),
        "{}",
        String::from_utf8_lossy(&complete_out.stderr)
    );
    assert_eq!(
        read_active_json(home.path())["session"]["credential"]["access"],
        "oauth-refreshed-acc"
    );

    let pending_count = fs::read_dir(state_dir(home.path()))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("pending-"))
        .count();
    assert_eq!(
        pending_count, 1,
        "pending record must remain after superseded complete"
    );
}

#[test]
fn second_section_reads_first_result() {
    let server = MockServer::start(|req, _| match (req.method.as_str(), req.target.as_str()) {
        ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
            if req.headers.get("authorization").map(String::as_str) == Some("Bearer acc-new") {
                MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
                )
            } else {
                MockResponse::json(400, r#"{"error":"ExpiredToken","message":"expired"}"#)
            }
        }
        ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-new","refreshJwt":"ref-new"}"#,
        ),
        _ => MockResponse::json(404, "{}"),
    });
    let home = tempfile::tempdir().unwrap();
    let barrier = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    write_bearer_session(home.path(), &server.endpoint, "acc-old", Some("ref-old"));

    let mut first = ChildGuard::spawn(
        home.path(),
        &["profile"],
        Some(barrier.path()),
        Some("session.consume.before-send"),
        None,
    );
    wait_for_reached(barrier.path(), "session.consume.before-send");
    assert_eq!(
        read_active_json(home.path())["session"]["credential"]["refresh"]["state"],
        "Consumed"
    );

    let mut second = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let profile_gets = server
            .requests()
            .into_iter()
            .filter(|(m, t)| m == "GET" && t.starts_with("/xrpc/app.bsky.actor.getProfile"))
            .count();
        if profile_gets >= 2 || Instant::now() >= wait_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    release_barrier(barrier.path(), "session.consume.before-send");
    let out1 = first.wait_with_timeout(Duration::from_secs(30));
    let out2 = second.wait_with_timeout(Duration::from_secs(30));
    assert_eq!(
        out1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(
        out2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let refresh_posts = server
        .requests()
        .into_iter()
        .filter(|(m, t)| m == "POST" && t == "/xrpc/com.atproto.server.refreshSession")
        .count();
    assert_eq!(refresh_posts, 1);
    assert_eq!(
        read_active_json(home.path())["session"]["credential"]["access"],
        "acc-new"
    );
}

#[test]
fn two_processes_refresh_once() {
    let get_profile_arrived = Arc::new(Mutex::new(0usize));
    let cvar = Arc::new(std::sync::Condvar::new());
    let arrived_clone = Arc::clone(&get_profile_arrived);
    let cvar_clone = Arc::clone(&cvar);

    let server = MockServer::start(move |req, stop| {
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
                if req.headers.get("authorization").map(String::as_str) == Some("Bearer acc-new") {
                    MockResponse::json(
                        200,
                        r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
                    )
                } else {
                    let mut count = arrived_clone.lock().unwrap();
                    *count += 1;
                    cvar_clone.notify_all();
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while *count < 2 && !stop.load(Ordering::SeqCst) {
                        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                            break;
                        };
                        let (guard, _) = cvar_clone.wait_timeout(count, rem).unwrap();
                        count = guard;
                    }
                    MockResponse::json(400, r#"{"error":"ExpiredToken","message":"expired"}"#)
                }
            }
            ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
                200,
                r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-new","refreshJwt":"ref-new"}"#,
            ),
            _ => MockResponse::json(404, "{}"),
        }
    });

    let home = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    write_bearer_session(home.path(), &server.endpoint, "acc-old", Some("ref-old"));

    let mut c1 = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
    let mut c2 = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
    let out1 = c1.wait_with_timeout(Duration::from_secs(30));
    let out2 = c2.wait_with_timeout(Duration::from_secs(30));
    assert_eq!(
        out1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert_eq!(
        out2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let refresh_posts = server
        .requests()
        .into_iter()
        .filter(|(m, t)| m == "POST" && t == "/xrpc/com.atproto.server.refreshSession")
        .count();
    assert!(
        refresh_posts <= 1,
        "expected at most 1 refresh, got {refresh_posts}"
    );
    assert_eq!(refresh_posts, 1);
}

#[test]
fn logout_superseded_by_login() {
    let server = MockServer::start(|req, _| {
        let host = req
            .headers
            .get("host")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let endpoint = format!("http://{host}");
        if let Some(resp) = handle_identity_request(req, &endpoint) {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/xrpc/com.atproto.server.deleteSession") => MockResponse::json(200, ""),
            ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
                200,
                r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-login-kept","refreshJwt":"ref-login-kept"}"#,
            ),
            _ => MockResponse::json(404, "{}"),
        }
    });
    let home = tempfile::tempdir().unwrap();
    let barrier = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

    let mut logout_child = ChildGuard::spawn(
        home.path(),
        &["logout"],
        Some(barrier.path()),
        Some("session.consume.before-send"),
        None,
    );
    wait_for_reached(barrier.path(), "session.consume.before-send");

    let mut login_child = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        None,
        None,
        None,
    );
    assert_eq!(
        login_child
            .wait_with_timeout(Duration::from_secs(30))
            .status
            .code(),
        Some(0)
    );

    release_barrier(barrier.path(), "session.consume.before-send");
    let logout_out = logout_child.wait_with_timeout(Duration::from_secs(30));
    assert_ne!(logout_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&logout_out.stderr).contains("superseded"));
    assert_eq!(
        read_active_json(home.path())["session"]["credential"]["access"],
        "acc-login-kept"
    );
}

#[test]
fn stop_positions_match_table() {
    let server = MockServer::start(|req, _| match (req.method.as_str(), req.target.as_str()) {
        ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
            if req.headers.get("authorization").map(String::as_str) == Some("Bearer acc-done") {
                MockResponse::json(
                    200,
                    r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
                )
            } else {
                MockResponse::json(400, r#"{"error":"ExpiredToken","message":"expired"}"#)
            }
        }
        ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-done","refreshJwt":"ref-done"}"#,
        ),
        ("POST", "/xrpc/com.atproto.server.deleteSession") => MockResponse::json(200, ""),
        _ => MockResponse::json(404, "{}"),
    });

    {
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut child = ChildGuard::spawn(
            home.path(),
            &["profile"],
            Some(barrier.path()),
            Some("session.consume.before-send"),
            None,
        );
        wait_for_reached(barrier.path(), "session.consume.before-send");
        child.kill_and_wait();

        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["refresh"]["state"],
            "Consumed"
        );
        let reqs_before = server.requests().len();
        let mut next = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
        let next_out = next.wait_with_timeout(Duration::from_secs(30));
        assert_ne!(next_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&next_out.stderr).contains("refresh_consumed"));
        let refresh_sent = server.requests()[reqs_before..]
            .iter()
            .filter(|(m, t)| m == "POST" && t == "/xrpc/com.atproto.server.refreshSession")
            .count();
        assert_eq!(refresh_sent, 0);
    }

    {
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut child = ChildGuard::spawn(
            home.path(),
            &["profile"],
            Some(barrier.path()),
            Some("session.result.before-write"),
            None,
        );
        wait_for_reached(barrier.path(), "session.result.before-write");
        child.kill_and_wait();

        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["refresh"]["state"],
            "Consumed"
        );
        let mut next = ChildGuard::spawn(home.path(), &["profile"], None, None, None);
        let next_out = next.wait_with_timeout(Duration::from_secs(30));
        assert_ne!(next_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&next_out.stderr).contains("refresh_consumed"));
    }

    {
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        let r0 = write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut child = ChildGuard::spawn(
            home.path(),
            &["logout"],
            Some(barrier.path()),
            Some("session.consume.before-send"),
            None,
        );
        wait_for_reached(barrier.path(), "session.consume.before-send");
        child.kill_and_wait();

        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["refresh"]["state"],
            "Consumed"
        );
        let mut next_logout = ChildGuard::spawn(home.path(), &["logout"], None, None, None);
        let next_out = next_logout.wait_with_timeout(Duration::from_secs(30));
        assert_ne!(next_out.status.code(), Some(0));
        assert!(String::from_utf8_lossy(&next_out.stderr).contains("refresh_consumed"));

        let mut forced = ChildGuard::spawn(home.path(), &["logout", "--force"], None, None, None);
        let forced_out = forced.wait_with_timeout(Duration::from_secs(30));
        assert_eq!(forced_out.status.code(), Some(0));
        let final_json = read_active_json(home.path());
        assert!(final_json.get("session").is_none());
        assert_eq!(final_json["epoch"], r0.epoch_hex());
    }
}

#[test]
fn goal_site_boundaries() {
    let server = MockServer::start(|req, _| match (req.method.as_str(), req.target.as_str()) {
        ("POST", "/xrpc/com.atproto.server.refreshSession") => MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-goal-ref","refreshJwt":"ref-goal-ref"}"#,
        ),
        ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-goal-site1","refreshJwt":"ref-goal-site1"}"#,
        ),
        ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => MockResponse::json(
            200,
            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test"}"#,
        ),
        _ => MockResponse::json(404, "{}"),
    });

    {
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);
        write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

        let mut child = ChildGuard::spawn(
            home.path(),
            &["goal", "com.atproto.server.refreshSession"],
            Some(barrier.path()),
            Some("session.result.before-write"),
            None,
        );
        wait_for_reached(barrier.path(), "session.result.before-write");
        child.kill_and_wait();

        assert_eq!(
            read_active_json(home.path())["session"]["credential"]["refresh"]["state"],
            "Consumed"
        );
    }

    {
        let home = tempfile::tempdir().unwrap();
        let barrier = tempfile::tempdir().unwrap();
        configure_endpoints(home.path(), &server.endpoint);

        let mut child = ChildGuard::spawn(
            home.path(),
            &[
                "goal",
                "profile.current",
                "--recipe",
                "profile.current.with-login",
                "--input",
                r#"login.input={"identifier":"account.test","password":"pw"}"#,
            ],
            Some(barrier.path()),
            Some("goal.site.after-response"),
            None,
        );
        wait_for_reached(barrier.path(), "goal.site.after-response");
        child.kill_and_wait();

        let saved = read_active_json(home.path());
        assert_eq!(saved["session"]["credential"]["access"], "acc-goal-site1");
        assert_eq!(
            saved["session"]["credential"]["refresh"]["token"],
            "ref-goal-site1"
        );
    }
}

#[test]
fn epoch_mismatch_after_recreate() {
    let server = MockServer::start(|req, _| {
        let host = req
            .headers
            .get("host")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let endpoint = format!("http://{host}");
        if let Some(resp) = handle_identity_request(req, &endpoint) {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/xrpc/com.atproto.server.createSession") => MockResponse::json(
                200,
                r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-recreated","refreshJwt":"ref-recreated"}"#,
            ),
            _ => MockResponse::json(404, "{}"),
        }
    });
    let home = tempfile::tempdir().unwrap();
    let barrier = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    let r1 = write_bearer_session(home.path(), &server.endpoint, "acc-0", Some("ref-0"));

    let mut stale_login = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        Some(barrier.path()),
        Some("login.before-write"),
        None,
    );
    wait_for_reached(barrier.path(), "login.before-write");

    fs::remove_file(state_dir(home.path()).join("active.json")).unwrap();
    let mut recreator = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        None,
        None,
        None,
    );
    assert_eq!(
        recreator
            .wait_with_timeout(Duration::from_secs(30))
            .status
            .code(),
        Some(0)
    );
    let recreated_epoch = read_active_json(home.path())["epoch"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(recreated_epoch, r1.epoch_hex());

    release_barrier(barrier.path(), "login.before-write");
    let stale_out = stale_login.wait_with_timeout(Duration::from_secs(30));
    assert_ne!(stale_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&stale_out.stderr).contains("superseded"));
    assert_eq!(read_active_json(home.path())["epoch"], recreated_epoch);
}

#[test]
fn create_exclusive_single_winner() {
    let counter = Arc::new(Mutex::new(0usize));
    let counter_clone = Arc::clone(&counter);
    let server = MockServer::start(move |req, _| {
        let host = req
            .headers
            .get("host")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let endpoint = format!("http://{host}");
        if let Some(resp) = handle_identity_request(req, &endpoint) {
            return resp;
        }
        match (req.method.as_str(), req.target.as_str()) {
            ("POST", "/xrpc/com.atproto.server.createSession") => {
                let mut n = counter_clone.lock().unwrap();
                *n += 1;
                let idx = *n;
                MockResponse::json(
                    200,
                    format!(
                        r#"{{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"acc-{idx}","refreshJwt":"ref-{idx}"}}"#
                    ),
                )
            }
            _ => MockResponse::json(404, "{}"),
        }
    });
    let home = tempfile::tempdir().unwrap();
    let b1 = tempfile::tempdir().unwrap();
    let b2 = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    assert!(!state_dir(home.path()).join("active.json").exists());

    let mut c1 = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        Some(b1.path()),
        Some("login.before-write"),
        None,
    );
    let mut c2 = ChildGuard::spawn(
        home.path(),
        &[
            "goal",
            "com.atproto.server.createSession",
            "--input",
            LOGIN_GOAL_INPUT,
        ],
        Some(b2.path()),
        Some("login.before-write"),
        None,
    );
    wait_for_reached(b1.path(), "login.before-write");
    wait_for_reached(b2.path(), "login.before-write");

    release_barrier(b1.path(), "login.before-write");
    release_barrier(b2.path(), "login.before-write");

    let out1 = c1.wait_with_timeout(Duration::from_secs(30));
    let out2 = c2.wait_with_timeout(Duration::from_secs(30));
    let codes = [out1.status.code(), out2.status.code()];
    assert!(
        (codes[0] == Some(0) && codes[1] == Some(1))
            || (codes[0] == Some(1) && codes[1] == Some(0)),
        "expected exactly one winner and one superseded failure, got {codes:?}"
    );
    let loser_stderr = if out1.status.code() == Some(1) {
        String::from_utf8_lossy(&out1.stderr)
    } else {
        String::from_utf8_lossy(&out2.stderr)
    };
    assert!(loser_stderr.contains("superseded"), "{loser_stderr}");
    assert_eq!(read_active_json(home.path())["revision"], 1);
}

#[test]
fn nonce_before_write_preserves_oauth_session() {
    let server = MockServer::start(|req, _| {
        let host = req
            .headers
            .get("host")
            .map(String::as_str)
            .unwrap_or("127.0.0.1");
        let endpoint = format!("http://{host}");
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", "/.well-known/oauth-protected-resource") => MockResponse::json(
                200,
                serde_json::json!({
                    "resource": endpoint,
                    "authorization_servers": [endpoint]
                })
                .to_string(),
            ),
            ("GET", "/.well-known/oauth-authorization-server") => {
                MockResponse::json(200, oauth_as_metadata(&endpoint).to_string())
            }
            ("POST", "/token") => MockResponse::json(
                200,
                r#"{"access_token":"oauth-new-acc","refresh_token":"oauth-new-ref","token_type":"DPoP","scope":"atproto","sub":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","expires_in":3600}"#,
            )
            .with_header("DPoP-Nonce", "new-auth-nonce"),
            ("GET", t) if t.starts_with("/xrpc/app.bsky.actor.getProfile") => {
                MockResponse::json(401, r#"{"error":"invalid_token"}"#)
                    .with_header("WWW-Authenticate", r#"DPoP error="invalid_token""#)
            }
            _ => MockResponse::json(404, "{}"),
        }
    });

    let home = tempfile::tempdir().unwrap();
    let barrier = tempfile::tempdir().unwrap();
    configure_endpoints(home.path(), &server.endpoint);
    write_oauth_session(
        home.path(),
        &server.endpoint,
        "oauth-old-acc",
        "oauth-old-ref",
    );

    let mut child = ChildGuard::spawn(
        home.path(),
        &["profile"],
        Some(barrier.path()),
        Some("nonce.before-write"),
        None,
    );
    wait_for_reached(barrier.path(), "nonce.before-write");
    child.kill_and_wait();

    let saved = read_active_json(home.path());
    assert_eq!(saved["session"]["credential"]["access"], "oauth-new-acc");
    assert_eq!(
        saved["session"]["credential"]["refresh"]["state"],
        "Available"
    );
}
