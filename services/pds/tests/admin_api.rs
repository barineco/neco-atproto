use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityTransport, ResolutionEnvironment, ResolutionObservation, ResolvingIdentity,
};
use neco_atproto_identity::types::SourceKind;
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::plc_directory::PlcDirectoryPort;
use neco_atproto_pds::signing::FileRepositoryKeyPort;
use neco_atproto_pds::{EmailTokenDeliveryPort, EmailTokenPurpose, PdsBuilder};

const TABLE_ACCOUNTS: &str = "accounts";
const TABLE_SESSIONS: &str = "sessions";
use redb::{Database, ReadableTable, TableDefinition};
use serde_json::{json, Value};

#[derive(Clone, Default)]
struct RecordingEmailDelivery {
    tokens: Arc<Mutex<Vec<(String, String)>>>,
}

impl RecordingEmailDelivery {
    fn latest_token(&self, did: &str) -> Option<String> {
        self.tokens
            .lock()
            .expect("email lock")
            .iter()
            .rev()
            .find(|(d, _)| d == did)
            .map(|(_, tok)| tok.clone())
    }
}

impl EmailTokenDeliveryPort for RecordingEmailDelivery {
    fn deliver(
        &self,
        _purpose: EmailTokenPurpose,
        did: &Did,
        _email: &str,
        token: &str,
        _expires_at: u64,
    ) -> Result<(), String> {
        self.tokens
            .lock()
            .expect("email lock")
            .push((did.as_str().to_owned(), token.to_owned()));
        Ok(())
    }
}

#[derive(Clone, Default)]
struct MemoryPlcDirectory {
    states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
    submissions: Arc<AtomicUsize>,
}

impl MemoryPlcDirectory {
    fn submission_count(&self) -> usize {
        self.submissions.load(Ordering::SeqCst)
    }
}

impl PlcDirectoryPort for MemoryPlcDirectory {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        self.submissions.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.states.lock().expect("plc lock");
        let next = match guard.get(did.as_str()) {
            None => VerifiedPlcState::from_genesis(operation)?,
            Some(current) => current.apply(operation)?,
        };
        let head = next.cid().as_str().to_owned();
        guard.insert(did.as_str().to_owned(), next);
        Ok(head)
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        self.states
            .lock()
            .expect("plc lock")
            .get(did.as_str())
            .cloned()
            .ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "current_state",
                    did.as_str(),
                    "memory-plc",
                    "DID not found",
                )
            })
    }

    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
        Ok(self
            .states
            .lock()
            .expect("plc lock")
            .get(did.as_str())
            .map(|state| {
                let order = state.directory_assumption().operation_order();
                if order.is_empty() {
                    vec![state.cid().as_str().to_owned()]
                } else {
                    order.iter().map(|cid| cid.as_str().to_owned()).collect()
                }
            })
            .unwrap_or_default())
    }
}

impl IdentityTransport for MemoryPlcDirectory {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        Err(IdentityFailure::new(
            IdentityFailureKind::HandleNotFound,
            "resolve_handle",
            handle.as_str(),
            "memory-plc",
            "handle resolution unused",
        ))
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        let state = self.current_state(did)?;
        let doc = state.document()?;
        let bytes = necoherence::semantic_codegen_runtime::encode_json(doc.raw())
            .expect("encode doc")
            .into_bytes();
        Ok(ResolutionObservation::new(
            "resolve_did",
            "memory-plc",
            bytes,
            SourceKind::Plc,
        ))
    }
}

struct ServerGateState {
    readers: usize,
    writer: bool,
}

fn server_gate() -> &'static (Mutex<ServerGateState>, std::sync::Condvar) {
    static GATE: std::sync::OnceLock<(Mutex<ServerGateState>, std::sync::Condvar)> =
        std::sync::OnceLock::new();
    GATE.get_or_init(|| {
        (
            Mutex::new(ServerGateState {
                readers: 0,
                writer: false,
            }),
            std::sync::Condvar::new(),
        )
    })
}

struct SharedServerGuard;

impl Drop for SharedServerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = server_gate();
        let mut g = match lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.readers -= 1;
        cvar.notify_all();
    }
}

#[cfg(feature = "test-fixtures")]
struct ExclusiveServerGuard;

#[cfg(feature = "test-fixtures")]
impl Drop for ExclusiveServerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = server_gate();
        let mut g = match lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.writer = false;
        cvar.notify_all();
    }
}

fn acquire_shared_server_guard() -> SharedServerGuard {
    let (lock, cvar) = server_gate();
    let mut g = match lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    while g.writer {
        g = match cvar.wait(g) {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
    }
    g.readers += 1;
    SharedServerGuard
}

#[cfg(feature = "test-fixtures")]
fn acquire_exclusive_server_guard() -> ExclusiveServerGuard {
    let (lock, cvar) = server_gate();
    let mut g = match lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    while g.writer || g.readers > 0 {
        g = match cvar.wait(g) {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
    }
    g.writer = true;
    ExclusiveServerGuard
}

struct TestServer {
    addr: SocketAddr,
    plc: MemoryPlcDirectory,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    _key_dir: Option<tempfile::TempDir>,
    _shared_guard: Option<SharedServerGuard>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl TestServer {
    fn start_memory(admin_password: Option<&str>, invite_code_required: bool) -> Self {
        let mut server =
            Self::start_memory_with_email_inner(admin_password, invite_code_required, None);
        server._shared_guard = Some(acquire_shared_server_guard());
        server
    }

    #[cfg(feature = "test-fixtures")]
    fn start_memory_unlocked(admin_password: Option<&str>, invite_code_required: bool) -> Self {
        Self::start_memory_with_email_inner(admin_password, invite_code_required, None)
    }

    fn start_memory_with_email(
        admin_password: Option<&str>,
        invite_code_required: bool,
        email_delivery: Option<Arc<dyn EmailTokenDeliveryPort>>,
    ) -> Self {
        let mut server = Self::start_memory_with_email_inner(
            admin_password,
            invite_code_required,
            email_delivery,
        );
        server._shared_guard = Some(acquire_shared_server_guard());
        server
    }

    fn start_memory_with_email_inner(
        admin_password: Option<&str>,
        invite_code_required: bool,
        email_delivery: Option<Arc<dyn EmailTokenDeliveryPort>>,
    ) -> Self {
        let key_dir = tempfile::tempdir().expect("key tempdir");
        let plc = MemoryPlcDirectory::default();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let endpoint = format!("http://{addr}");
        let mut builder = PdsBuilder::new(Did::new("did:web:pds.test").expect("did"))
            .jwt_secret([0x24; 32])
            .pds_endpoint(&endpoint)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(key_dir.path().join("repository-keys"))
                    .expect("key port"),
            ))
            .plc_directory(Arc::new(plc.clone()))
            .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
                plc.clone(),
                ResolutionEnvironment::Development,
            ))))
            .invite_code_required(invite_code_required)
            .enable_firehose();
        if let Some(pw) = admin_password {
            builder = builder.admin_password(pw);
        }
        if let Some(delivery) = email_delivery {
            builder = builder.email_token_delivery(delivery);
        }
        let app = builder.build_memory().expect("build memory pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(
                listener,
                stop_flag,
                neco_atproto_pds::stderr_connection_failure_sink(),
            );
        });
        Self {
            addr,
            plc,
            stop,
            thread: Some(thread),
            _key_dir: Some(key_dir),
            _shared_guard: None,
        }
    }

    fn start_file(
        data_dir: &Path,
        plc: MemoryPlcDirectory,
        admin_password: Option<&str>,
        invite_code_required: bool,
    ) -> Self {
        let mut server =
            Self::start_file_unlocked(data_dir, plc, admin_password, invite_code_required);
        server._shared_guard = Some(acquire_shared_server_guard());
        server
    }

    fn build_file_app(
        data_dir: &Path,
        endpoint: &str,
        plc: MemoryPlcDirectory,
        admin_password: Option<&str>,
        invite_code_required: bool,
    ) -> Result<neco_atproto_pds::PdsApp, Box<neco_atproto_pds::PdsError>> {
        let mut builder = PdsBuilder::new(Did::new("did:web:pds.test").expect("did"))
            .jwt_secret([0x24; 32])
            .pds_endpoint(endpoint)
            .data_dir(data_dir)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(data_dir.join("repository-keys")).expect("key port"),
            ))
            .plc_directory(Arc::new(plc.clone()))
            .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
                plc,
                ResolutionEnvironment::Development,
            ))))
            .invite_code_required(invite_code_required)
            .enable_firehose();
        if let Some(pw) = admin_password {
            builder = builder.admin_password(pw);
        }
        builder.build_file().map_err(Box::new)
    }

    fn try_build_file(
        data_dir: &Path,
        plc: MemoryPlcDirectory,
        admin_password: Option<&str>,
        invite_code_required: bool,
    ) -> Result<neco_atproto_pds::PdsApp, Box<neco_atproto_pds::PdsError>> {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let endpoint = format!("http://{addr}");
        drop(listener);
        Self::build_file_app(
            data_dir,
            &endpoint,
            plc,
            admin_password,
            invite_code_required,
        )
    }

    fn start_file_unlocked(
        data_dir: &Path,
        plc: MemoryPlcDirectory,
        admin_password: Option<&str>,
        invite_code_required: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let endpoint = format!("http://{addr}");
        let app = Self::build_file_app(
            data_dir,
            &endpoint,
            plc.clone(),
            admin_password,
            invite_code_required,
        )
        .expect("build file pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(
                listener,
                stop_flag,
                neco_atproto_pds::stderr_connection_failure_sink(),
            );
        });
        Self {
            addr,
            plc,
            stop,
            thread: Some(thread),
            _key_dir: None,
            _shared_guard: None,
        }
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(self.addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let body_bytes = body.unwrap_or(&[]);
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            body_bytes.len()
        );
        let mut has_ct = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body_bytes.is_empty() && !has_ct {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).expect("write header");
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).expect("write body");
        }
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("header terminator");
        let head = String::from_utf8_lossy(&raw[..header_end]);
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");
        let payload = &raw[header_end + 4..];
        let json_val = if payload.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(payload)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(payload).into_owned()))
        };
        (status, json_val)
    }

    fn post_json(&self, path: &str, headers: &[(&str, &str)], body: &Value) -> (u16, Value) {
        let bytes = serde_json::to_vec(body).expect("encode json");
        self.request("POST", path, headers, Some(&bytes))
    }
}

fn basic_auth(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        neco_base64::encode(format!("{user}:{pass}").as_bytes())
    )
}

#[test]
fn health_endpoint_responds_with_and_without_auth_headers() {
    let server = TestServer::start_memory(Some("admin-pass"), false);
    let auth_basic = basic_auth("admin", "admin-pass");
    for headers in [
        vec![],
        vec![("Authorization", auth_basic.as_str())],
        vec![("Authorization", "Bearer some-token")],
    ] {
        let (status, body) = server.request("GET", "/xrpc/_health", &headers, None);
        assert_eq!(status, 200);
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    }
}

#[test]
fn admin_endpoints_fail_closed_and_preserve_regular_xrpc_basic_rejection() {
    let admin_routes: &[(&str, &str, Option<Value>)] = &[
        (
            "GET",
            "/xrpc/com.atproto.admin.getAccountInfo?did=did:plc:abc",
            None,
        ),
        ("GET", "/xrpc/neco.pds.admin.listAccounts", None),
        (
            "POST",
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            Some(json!({})),
        ),
        (
            "POST",
            "/xrpc/neco.pds.admin.updateAccountStatus",
            Some(json!({})),
        ),
        (
            "POST",
            "/xrpc/com.atproto.server.createInviteCode",
            Some(json!({"useCount": 1})),
        ),
        ("GET", "/xrpc/neco.pds.admin.listInviteCodes", None),
        (
            "POST",
            "/xrpc/com.atproto.admin.disableInviteCodes",
            Some(json!({})),
        ),
        ("GET", "/xrpc/neco.pds.admin.listRepos", None),
        ("GET", "/xrpc/neco.pds.admin.getServerStats", None),
    ];

    let unconfigured = TestServer::start_memory(None, false);
    let any_basic = basic_auth("admin", "anything");
    for (method, path, body) in admin_routes {
        let bytes = body.as_ref().map(|v| serde_json::to_vec(v).unwrap());
        let (status, resp) = unconfigured.request(
            method,
            path,
            &[("Authorization", any_basic.as_str())],
            bytes.as_deref(),
        );
        assert_eq!(status, 401, "unconfigured must reject {path}");
        assert_eq!(resp["error"], "AuthenticationRequired");
    }

    let configured = TestServer::start_memory(Some("s3cr3t"), false);
    let wrong_pass = basic_auth("admin", "wrong");
    let wrong_user = basic_auth("notadmin", "s3cr3t");
    for (method, path, body) in admin_routes {
        let bytes = body.as_ref().map(|v| serde_json::to_vec(v).unwrap());
        for header in [
            None,
            Some(wrong_pass.as_str()),
            Some("Bearer s3cr3t"),
            Some("DPoP s3cr3t"),
        ] {
            let headers: Vec<(&str, &str)> = header
                .map(|h| vec![("Authorization", h)])
                .unwrap_or_default();
            let (status, resp) = configured.request(method, path, &headers, bytes.as_deref());
            assert_eq!(
                status, 401,
                "must reject {method} {path} with {header:?}: {resp}"
            );
            assert_eq!(resp["error"], "AuthenticationRequired");
        }
    }
    for header in [
        Some(wrong_user.as_str()),
        Some("Basic !!!invalid-base64!!!"),
    ] {
        let headers: Vec<(&str, &str)> = header
            .map(|h| vec![("Authorization", h)])
            .unwrap_or_default();
        let (status, resp) =
            configured.request("GET", "/xrpc/neco.pds.admin.getServerStats", &headers, None);
        assert_eq!(status, 401);
        assert_eq!(resp["error"], "AuthenticationRequired");
    }

    for srv in [&unconfigured, &configured] {
        for header in [
            None,
            Some(wrong_pass.as_str()),
            Some("Bearer s3cr3t"),
            Some("DPoP s3cr3t"),
        ] {
            let headers: Vec<(&str, &str)> = header
                .map(|h| vec![("Authorization", h)])
                .unwrap_or_default();
            let (status, body) = srv.request("GET", "/xrpc/_health", &headers, None);
            assert_eq!(
                status, 200,
                "health must stay public with {header:?}: {body}"
            );
        }
    }

    let valid_basic = basic_auth("admin", "s3cr3t");
    let (status, _) = configured.request(
        "GET",
        "/xrpc/com.atproto.server.getSession",
        &[("Authorization", valid_basic.as_str())],
        None,
    );
    assert_eq!(status, 401, "regular XRPC must still reject Basic auth");
}

#[test]
fn account_info_list_pagination_and_session_deduplication() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let mut created_dids = Vec::new();
    for handle in ["alice.test", "bob.test", "carol.test"] {
        let (status, body) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": handle,
                "password": "password-1234",
                "email": format!("{handle}@example.test"),
            }),
        );
        assert_eq!(status, 200, "createAccount failed: {body}");
        created_dids.push(body["did"].as_str().expect("did").to_owned());
    }
    created_dids.sort();

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.createSession",
        &[],
        &json!({
            "identifier": "alice.test",
            "password": "password-1234",
        }),
    );
    assert_eq!(status, 200);

    let alice_did = {
        let (s, b) = server.request(
            "GET",
            "/xrpc/com.atproto.identity.resolveHandle?handle=alice.test",
            &[],
            None,
        );
        assert_eq!(s, 200);
        b["did"].as_str().expect("alice did").to_owned()
    };

    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={alice_did}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200, "getAccountInfo: {info}");
    assert_eq!(info["did"], alice_did);
    assert_eq!(info["handle"], "alice.test");
    assert!(info["indexedAt"].as_str().is_some_and(|s| s.ends_with('Z')));
    assert_eq!(info["status"], "active");
    assert_eq!(info["active"], true);
    assert!(info["rev"].as_str().is_some());
    assert_eq!(info["sessionCount"], 2);

    let (status, err) = server.request(
        "GET",
        "/xrpc/com.atproto.admin.getAccountInfo?did=not-a-did",
        &auth_header,
        None,
    );
    assert_eq!(status, 400);
    assert_eq!(err["error"], "InvalidRequest");

    let (status, err) = server.request(
        "GET",
        "/xrpc/com.atproto.admin.getAccountInfo?did=did:plc:missingaccount12345678",
        &auth_header,
        None,
    );
    assert_eq!(status, 404);
    assert_eq!(err["error"], "AccountNotFound");

    let (status, page1) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.listAccounts?limit=2",
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    let accounts1 = page1["accounts"].as_array().expect("accounts array");
    assert_eq!(accounts1.len(), 2);
    let cursor = page1["cursor"].as_str().expect("page1 cursor");

    let (status, page2) = server.request(
        "GET",
        &format!("/xrpc/neco.pds.admin.listAccounts?limit=2&cursor={cursor}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    let accounts2 = page2["accounts"].as_array().expect("accounts2 array");
    assert_eq!(accounts2.len(), 1);
    assert!(page2.get("cursor").is_none());

    let listed_dids: Vec<String> = accounts1
        .iter()
        .chain(accounts2.iter())
        .map(|a| {
            assert!(a["indexedAt"].as_str().is_some_and(|s| s.ends_with('Z')));
            a["did"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(listed_dids, created_dids);

    for bad_query in ["limit=0", "limit=101", "limit=abc"] {
        let (status, _) = server.request(
            "GET",
            &format!("/xrpc/neco.pds.admin.listAccounts?{bad_query}"),
            &auth_header,
            None,
        );
        assert_eq!(status, 400);
    }

    let (status, rpage1) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.listRepos?limit=2",
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    let repos1 = rpage1["repos"].as_array().expect("repos1");
    assert_eq!(repos1.len(), 2);
    assert!(repos1[0]["head"].as_str().is_some());
    assert!(repos1[0]["rev"].as_str().is_some());
    let rcursor = rpage1["cursor"].as_str().expect("repos cursor");
    let (status, rpage2) = server.request(
        "GET",
        &format!("/xrpc/neco.pds.admin.listRepos?limit=2&cursor={rcursor}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(rpage2["repos"].as_array().expect("repos2").len(), 1);
    assert!(rpage2.get("cursor").is_none());
}

#[test]
fn account_status_transitions_roundtrip_and_invalid_cases() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({ "handle": "status.test", "password": "password-1234" }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "activate" }),
    );
    assert_eq!(status, 200, "idempotent activate: {body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["active"], true);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "suspend" }),
    );
    assert_eq!(status, 200, "suspend: {body}");
    assert_eq!(body["status"], "suspended");
    assert_eq!(body["active"], false);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "takedown" }),
    );
    assert_eq!(status, 200, "takedown under suspend: {body}");
    assert_eq!(body["status"], "takendown");
    assert_eq!(body["active"], false);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "activate" }),
    );
    assert_eq!(status, 200, "activate from suspended: {body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["active"], true);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "takedown" }),
    );
    assert_eq!(status, 200, "takedown: {body}");
    assert_eq!(body["status"], "takendown");
    assert_eq!(body["active"], false);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "activate" }),
    );
    assert_eq!(status, 200, "activate from takendown: {body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["active"], true);

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "unknown" }),
    );
    assert_eq!(status, 400);

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": "did:plc:missingaccount12345678", "action": "suspend" }),
    );
    assert_eq!(status, 404);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true, "ref": "mod-1" },
        }),
    );
    assert_eq!(status, 200, "subject takedown: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["takedown"]["ref"], "mod-1");

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "subject untakedown: {body}");

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "subject deactivate: {body}");

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": false },
        }),
    );
    assert_eq!(status, 200);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "simultaneous attributes: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["deactivated"]["applied"], true);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
        }),
    );
    assert_eq!(status, 200, "empty attributes noop: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["deactivated"]["applied"], true);
}

#[test]
fn invite_code_lifecycle_stats_and_file_restart_recovery() {
    let dir = tempfile::tempdir().expect("file pds dir");
    let plc = MemoryPlcDirectory::default();
    let auth = basic_auth("admin", "file-admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (code1, code2, did1);
    {
        let server = TestServer::start_file(dir.path(), plc.clone(), Some("file-admin-pw"), true);

        let (status, desc) =
            server.request("GET", "/xrpc/com.atproto.server.describeServer", &[], None);
        assert_eq!(status, 200);
        assert_eq!(desc["inviteCodeRequired"], true);

        let (status, err) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({ "handle": "noinvite.test", "password": "password-1234" }),
        );
        assert_eq!(status, 400);
        assert_eq!(err["error"], "InvalidInviteCode");
        assert_eq!(server.plc.submission_count(), 0);

        let (status, err) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "badinvite.test",
                "password": "password-1234",
                "inviteCode": "pds-does-not-exist",
            }),
        );
        assert_eq!(status, 400);
        assert_eq!(err["error"], "InvalidInviteCode");
        assert_eq!(server.plc.submission_count(), 0);

        let (status, _) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 0 }),
        );
        assert_eq!(status, 400);

        let (status, _) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 1, "forAccount": "not-a-did" }),
        );
        assert_eq!(status, 400);

        let (status, created_code) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 2 }),
        );
        assert_eq!(status, 200);
        code1 = created_code["code"].as_str().expect("code1").to_owned();

        let (status, acc1) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "first.test",
                "password": "password-1234",
                "inviteCode": code1,
            }),
        );
        assert_eq!(status, 200, "acc1: {acc1}");
        did1 = acc1["did"].as_str().expect("did1").to_owned();
        let access1 = acc1["accessJwt"].as_str().expect("access1").to_owned();

        let bearer1 = format!("Bearer {access1}");
        let (status, _) = server.request(
            "POST",
            "/xrpc/com.atproto.repo.uploadBlob",
            &[
                ("Authorization", bearer1.as_str()),
                ("Content-Type", "application/octet-stream"),
            ],
            Some(b"hello-blob-payload"),
        );
        assert_eq!(status, 200);

        let (status, acc2) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "second.test",
                "password": "password-1234",
                "inviteCode": code1,
            }),
        );
        assert_eq!(status, 200, "acc2: {acc2}");

        let before_exhausted = server.plc.submission_count();
        let (status, err) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "third.test",
                "password": "password-1234",
                "inviteCode": code1,
            }),
        );
        assert_eq!(status, 400);
        assert_eq!(err["error"], "InvalidInviteCode");
        assert_eq!(server.plc.submission_count(), before_exhausted);

        let (status, created_code2) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 5, "forAccount": did1 }),
        );
        assert_eq!(status, 200);
        code2 = created_code2["code"].as_str().expect("code2").to_owned();

        let (status, disabled) = server.post_json(
            "/xrpc/com.atproto.admin.disableInviteCodes",
            &auth_header,
            &json!({ "accounts": [did1] }),
        );
        assert_eq!(status, 200);
        assert_eq!(disabled["disabledCount"], 1);

        let (status, err) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "fourth.test",
                "password": "password-1234",
                "inviteCode": code2,
            }),
        );
        assert_eq!(status, 400);
        assert_eq!(err["error"], "InvalidInviteCode");

        let (status, _) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &auth_header,
            &json!({ "did": did1, "action": "suspend" }),
        );
        assert_eq!(status, 200);

        let (status, stats) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.getServerStats",
            &auth_header,
            None,
        );
        assert_eq!(status, 200, "stats: {stats}");
        assert_eq!(stats["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(stats["accounts"]["total"], 2);
        assert_eq!(stats["accounts"]["active"], 1);
        assert_eq!(stats["accounts"]["suspended"], 1);
        assert_eq!(stats["accounts"]["takendown"], 0);
        assert_eq!(stats["accounts"]["deactivated"], 0);
        assert_eq!(stats["accounts"]["deleted"], 0);
        assert_eq!(
            stats["accounts"]["active"].as_u64().unwrap()
                + stats["accounts"]["suspended"].as_u64().unwrap()
                + stats["accounts"]["takendown"].as_u64().unwrap()
                + stats["accounts"]["deactivated"].as_u64().unwrap()
                + stats["accounts"]["deleted"].as_u64().unwrap(),
            stats["accounts"]["total"].as_u64().unwrap()
        );
        assert_eq!(stats["repos"]["total"], 2);
        assert_eq!(stats["blobs"]["count"], 1);
        assert_eq!(stats["blobs"]["totalBytes"], 18);
        assert_eq!(stats["firehose"]["enabled"], true);
        assert!(stats["firehose"]["lastSeq"].as_u64().unwrap() > 0);
        assert!(stats["storage"]["tableCount"].as_u64().unwrap() > 0);
        assert!(stats["storage"]["totalValueBytes"].as_u64().unwrap() > 0);
        assert_eq!(stats["invites"]["required"], true);
        assert_eq!(stats["invites"]["total"], 2);
        assert_eq!(stats["invites"]["active"], 0);
    }

    let restarted = TestServer::start_file(dir.path(), plc, Some("file-admin-pw"), true);
    let (status, listed) = restarted.request(
        "GET",
        "/xrpc/neco.pds.admin.listInviteCodes",
        &auth_header,
        None,
    );
    assert_eq!(status, 200, "restarted listInviteCodes: {listed}");
    let codes = listed["codes"].as_array().expect("codes");
    assert_eq!(codes.len(), 2);
    let c1 = codes.iter().find(|c| c["code"] == code1).expect("code1");
    assert_eq!(c1["available"], 0);
    assert_eq!(c1["disabled"], false);
    assert_eq!(c1["uses"].as_array().expect("uses").len(), 2);
    let c2 = codes.iter().find(|c| c["code"] == code2).expect("code2");
    assert_eq!(c2["disabled"], true);
    assert_eq!(c2["forAccount"], did1);

    let (status, info) = restarted.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did1}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "suspended");
    assert_eq!(info["active"], false);
}

#[test]
fn user_activate_account_cannot_override_admin_suspend_or_takedown() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let admin_auth = basic_auth("admin", "admin-pw");
    let admin_header = [("Authorization", admin_auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({
            "handle": "alice.test",
            "password": "password-1234",
            "email": "alice@example.test",
        }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();
    let access_jwt = created["accessJwt"].as_str().expect("accessJwt").to_owned();
    let refresh_jwt = created["refreshJwt"]
        .as_str()
        .expect("refreshJwt")
        .to_owned();
    let user_auth = format!("Bearer {access_jwt}");
    let user_header = [("Authorization", user_auth.as_str())];
    let refresh_auth = format!("Bearer {refresh_jwt}");
    let refresh_header = [("Authorization", refresh_auth.as_str())];

    for (action, expected_status) in [("suspend", "suspended"), ("takedown", "takendown")] {
        let (status, _) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &admin_header,
            &json!({ "did": did, "action": action }),
        );
        assert_eq!(status, 200);

        let (status, _) = server.request(
            "GET",
            "/xrpc/com.atproto.server.getSession",
            &user_header,
            None,
        );
        assert_eq!(
            status, 403,
            "pre-existing Bearer accessJwt getSession must fail while {expected_status}"
        );

        let (status, _) = server.request(
            "POST",
            "/xrpc/com.atproto.server.refreshSession",
            &refresh_header,
            None,
        );
        assert_eq!(
            status, 403,
            "pre-existing Bearer refreshJwt refreshSession must fail while {expected_status}"
        );

        let (status, _) = server.request(
            "POST",
            "/xrpc/com.atproto.server.activateAccount",
            &user_header,
            None,
        );
        assert_eq!(
            status, 200,
            "user self-activate without deactivation must be 200 unchanged while {expected_status}"
        );

        let (status, info) = server.request(
            "GET",
            &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
            &admin_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(info["status"], expected_status);
        assert_eq!(info["active"], false);

        let (status, _) = server.post_json(
            "/xrpc/com.atproto.server.deactivateAccount",
            &user_header,
            &json!({}),
        );
        assert_eq!(status, 200);

        let (status, _) = server.request(
            "POST",
            "/xrpc/com.atproto.server.activateAccount",
            &user_header,
            None,
        );
        assert_eq!(
            status, 403,
            "user self-activate with deactivation must fail with AdministrativeHold while {expected_status}"
        );

        let (status, info) = server.request(
            "GET",
            &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
            &admin_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(info["status"], expected_status);
        assert_eq!(info["active"], false);

        let (status, _) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &admin_header,
            &json!({ "did": did, "action": "activate" }),
        );
        assert_eq!(status, 200);
    }

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.deactivateAccount",
        &user_header,
        &json!({}),
    );
    assert_eq!(status, 200);
    let (status, _) = server.request(
        "POST",
        "/xrpc/com.atproto.server.activateAccount",
        &user_header,
        None,
    );
    assert_eq!(
        status, 200,
        "user self-activate must succeed from deactivated"
    );
}

#[test]
fn update_subject_status_enforces_closed_state_input_matrix() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let admin_auth = basic_auth("admin", "admin-pw");
    let admin_header = [("Authorization", admin_auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({
            "handle": "matrix.test",
            "password": "password-1234",
            "email": "matrix@example.test",
        }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();

    for (takedown_val, deactivated_val) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let (status, body) = server.post_json(
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            &admin_header,
            &json!({
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
                "takedown": { "applied": takedown_val },
                "deactivated": { "applied": deactivated_val },
            }),
        );
        assert_eq!(status, 200, "simultaneous attributes must succeed: {body}");
        assert_eq!(body["takedown"]["applied"], takedown_val);
        assert_eq!(body["deactivated"]["applied"], deactivated_val);
    }

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "deactivate: {body}");
    assert_eq!(body["deactivated"]["applied"], true);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "idempotent deactivate: {body}");
    assert_eq!(body["deactivated"]["applied"], true);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "deactivated + takedown false: {body}");
    assert_eq!(body["deactivated"]["applied"], true);
    assert_eq!(body["takedown"]["applied"], false);
    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        &admin_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "deactivated");
    assert_eq!(info["active"], false);

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.createSession",
        &[],
        &json!({ "identifier": "matrix.test", "password": "password-1234" }),
    );
    assert_eq!(
        status, 200,
        "createSession on deactivated must succeed for repair"
    );

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "reactivate from deactivated: {body}");
    assert_eq!(body["deactivated"]["applied"], false);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true, "ref": "case-42" },
        }),
    );
    assert_eq!(status, 200, "takedown: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["takedown"]["ref"], "case-42");

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true, "ref": "case-42" },
        }),
    );
    assert_eq!(status, 200, "idempotent takedown: {body}");
    assert_eq!(body["takedown"]["applied"], true);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "deactivated": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "takendown + deactivated false: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["deactivated"]["applied"], false);
    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        &admin_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "takendown");
    assert_eq!(info["active"], false);

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.createSession",
        &[],
        &json!({ "identifier": "matrix.test", "password": "password-1234" }),
    );
    assert_eq!(status, 401, "createSession on takendown must be rejected");

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "lift takedown: {body}");
    assert_eq!(body["takedown"]["applied"], false);

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &admin_header,
        &json!({ "did": did, "action": "suspend" }),
    );
    assert_eq!(status, 200);

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &admin_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "suspended + takedown false: {body}");
    assert_eq!(body["takedown"]["applied"], false);
    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        &admin_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "suspended");
    assert_eq!(info["active"], false);

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.createSession",
        &[],
        &json!({ "identifier": "matrix.test", "password": "password-1234" }),
    );
    assert_eq!(status, 401, "createSession on suspended must be rejected");
}

#[test]
fn server_stats_invariants_hold_for_every_status_bucket() {
    let email_delivery = Arc::new(RecordingEmailDelivery::default());
    let server =
        TestServer::start_memory_with_email(Some("admin-pw"), false, Some(email_delivery.clone()));
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let mut dids = Vec::new();
    let mut access_tokens = Vec::new();
    for handle in [
        "bucket-active.test",
        "bucket-suspended.test",
        "bucket-takendown.test",
        "bucket-deactivated.test",
        "bucket-deleted.test",
    ] {
        let (status, created) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": handle,
                "password": "password-1234",
                "email": format!("{handle}@example.test"),
            }),
        );
        assert_eq!(status, 200, "create {handle}: {created}");
        dids.push(created["did"].as_str().expect("did").to_owned());
        access_tokens.push(created["accessJwt"].as_str().expect("accessJwt").to_owned());
    }

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": dids[1], "action": "suspend" }),
    );
    assert_eq!(status, 200);

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": dids[2], "action": "takedown" }),
    );
    assert_eq!(status, 200);

    let deact_auth = format!("Bearer {}", access_tokens[3]);
    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.deactivateAccount",
        &[("Authorization", deact_auth.as_str())],
        &json!({}),
    );
    assert_eq!(status, 200);

    let del_auth = format!("Bearer {}", access_tokens[4]);
    let (status, _) = server.request(
        "POST",
        "/xrpc/com.atproto.server.requestAccountDelete",
        &[("Authorization", del_auth.as_str())],
        None,
    );
    assert_eq!(status, 200);
    let del_token = email_delivery
        .latest_token(&dids[4])
        .expect("recorded delete token");
    let (status, del_body) = server.post_json(
        "/xrpc/com.atproto.server.deleteAccount",
        &[("Authorization", del_auth.as_str())],
        &json!({
            "did": dids[4],
            "password": "password-1234",
            "token": del_token,
        }),
    );
    assert_eq!(status, 200, "deleteAccount: {del_body}");

    let (status, stats) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.getServerStats",
        &auth_header,
        None,
    );
    assert_eq!(status, 200, "stats: {stats}");
    assert_eq!(stats["accounts"]["active"], 1);
    assert_eq!(stats["accounts"]["suspended"], 1);
    assert_eq!(stats["accounts"]["takendown"], 1);
    assert_eq!(stats["accounts"]["deactivated"], 1);
    assert_eq!(stats["accounts"]["deleted"], 1);
    assert_eq!(stats["accounts"]["total"], 5);

    let (status, repos) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.listRepos?limit=100",
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    let repo_count = repos["repos"].as_array().expect("repos array").len() as u64;
    assert_eq!(repo_count, 5);
    assert_eq!(stats["repos"]["total"], repo_count);
}

#[test]
fn corrupted_stored_account_fails_closed_in_listings() {
    let dir = tempfile::tempdir().expect("file pds dir");
    let plc = MemoryPlcDirectory::default();

    let did = {
        let server = TestServer::start_file(dir.path(), plc.clone(), Some("admin-pw"), false);
        let (status, created) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "corrupt-account.test",
                "password": "password-1234",
            }),
        );
        assert_eq!(status, 200);
        created["did"].as_str().expect("did").to_owned()
    };

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let table: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(TABLE_ACCOUNTS);
        let wtx = db.begin_write().expect("begin write");
        {
            let mut accounts = wtx.open_table(table).expect("open accounts table");
            let raw = accounts
                .get(did.as_str())
                .expect("read account")
                .expect("account exists")
                .value()
                .to_vec();
            let mut obj: Value = serde_json::from_slice(&raw).expect("account json");
            obj["indexedAt"] = Value::String("not-a-datetime".to_owned());
            let encoded = serde_json::to_vec(&obj).expect("encode");
            accounts
                .insert(did.as_str(), encoded.as_slice())
                .expect("write corrupted account");
        }
        wtx.commit().expect("commit");
    }

    let err = match TestServer::try_build_file(dir.path(), plc, Some("admin-pw"), false) {
        Ok(_) => panic!("corrupted stored account indexedAt must fail startup"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("account decoding failed"),
        "unexpected error: {err}"
    );
}

#[test]
fn corrupted_session_record_is_not_counted() {
    let dir = tempfile::tempdir().expect("file pds dir");
    let plc = MemoryPlcDirectory::default();
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let did = {
        let server = TestServer::start_file(dir.path(), plc.clone(), Some("admin-pw"), false);
        let (status, created) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "corrupt-session.test",
                "password": "password-1234",
            }),
        );
        assert_eq!(status, 200);
        created["did"].as_str().expect("did").to_owned()
    };

    {
        let db = Database::open(dir.path().join("pds-meta.redb")).expect("open redb");
        let table: TableDefinition<'_, &str, &[u8]> = TableDefinition::new(TABLE_SESSIONS);
        let wtx = db.begin_write().expect("begin write");
        {
            let mut sessions = wtx.open_table(table).expect("open sessions table");
            let session_key = sessions
                .iter()
                .expect("iter sessions")
                .next()
                .expect("at least one session")
                .expect("session entry")
                .0
                .value()
                .to_owned();
            let corrupted = serde_json::json!({ "did": did }).to_string();
            sessions
                .insert(session_key.as_str(), corrupted.as_bytes())
                .expect("overwrite corrupted session");
        }
        wtx.commit().expect("commit");
    }

    let restarted = TestServer::start_file(dir.path(), plc, Some("admin-pw"), false);
    for path in [
        format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        "/xrpc/neco.pds.admin.listAccounts".to_owned(),
    ] {
        let (status, body) = restarted.request("GET", &path, &auth_header, None);
        assert_eq!(status, 500, "corrupted session must fail {path}: {body}");
        assert_eq!(body["error"], "InternalServerError");
    }
}

#[test]
fn update_subject_status_accepts_both_attributes_and_neither() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({ "handle": "both-attr.test", "password": "password-1234" }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true, "ref": "td-both" },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "both attributes: {body}");
    assert_eq!(body["takedown"]["applied"], true);
    assert_eq!(body["takedown"]["ref"], "td-both");
    assert_eq!(body["deactivated"]["applied"], true);

    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "takendown");
    assert_eq!(info["active"], false);

    let (status, noop_body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
        }),
    );
    assert_eq!(status, 200, "neither attribute: {noop_body}");
    assert_eq!(noop_body["takedown"]["applied"], true);
    assert_eq!(noop_body["deactivated"]["applied"], true);
}

#[test]
fn update_account_status_reports_post_transition_state() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({ "handle": "post-state.test", "password": "password-1234" }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();
    let access = created["accessJwt"].as_str().expect("accessJwt");
    let bearer = format!("Bearer {access}");

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.server.deactivateAccount",
        &[("Authorization", bearer.as_str())],
        &json!({}),
    );
    assert_eq!(status, 200);

    for (action, expected_status, expected_active) in [
        ("takedown", "takendown", false),
        ("activate", "active", true),
        ("suspend", "suspended", false),
        ("takedown", "takendown", false),
    ] {
        let (status, body) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &auth_header,
            &json!({ "did": did, "action": action }),
        );
        assert_eq!(status, 200, "{action}: {body}");
        assert_eq!(body["status"], expected_status);
        assert_eq!(body["active"], expected_active);

        let (status, info) = server.request(
            "GET",
            &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(info["status"], expected_status);
        assert_eq!(info["active"], expected_active);
    }
}

#[test]
fn user_deactivation_is_accepted_under_takedown() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    for (handle, action, expected_status) in [
        ("deact-under-td.test", "takedown", "takendown"),
        ("deact-under-susp.test", "suspend", "suspended"),
    ] {
        let (status, created) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({ "handle": handle, "password": "password-1234" }),
        );
        assert_eq!(status, 200);
        let did = created["did"].as_str().expect("did").to_owned();
        let access = created["accessJwt"].as_str().expect("accessJwt").to_owned();
        let bearer = format!("Bearer {access}");

        let (status, _) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &auth_header,
            &json!({ "did": did, "action": action }),
        );
        assert_eq!(status, 200);

        let (status, body) = server.post_json(
            "/xrpc/com.atproto.server.deactivateAccount",
            &[("Authorization", bearer.as_str())],
            &json!({}),
        );
        assert_eq!(status, 200, "deactivate under {expected_status}: {body}");

        let (status, subj) = server.post_json(
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            &auth_header,
            &json!({
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            }),
        );
        assert_eq!(status, 200);
        assert_eq!(subj["deactivated"]["applied"], true);

        let (status, info) = server.request(
            "GET",
            &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(info["status"], expected_status);
        assert_eq!(info["active"], false);
    }
}

#[test]
fn clear_takedown_keeps_deactivation() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({ "handle": "keep-deact.test", "password": "password-1234" }),
    );
    assert_eq!(status, 200);
    let did = created["did"].as_str().expect("did").to_owned();

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true, "ref": "td-keep" },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "seed takedown + deactivated: {body}");

    let (status, body) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": false },
        }),
    );
    assert_eq!(status, 200, "clear takedown: {body}");
    assert_eq!(body["takedown"]["applied"], false);
    assert_eq!(body["deactivated"]["applied"], true);

    let (status, info) = server.request(
        "GET",
        &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
        &auth_header,
        None,
    );
    assert_eq!(status, 200);
    assert_eq!(info["status"], "deactivated");
    assert_eq!(info["active"], false);
}

#[test]
fn takedown_under_suspension_matches_across_routes() {
    let server = TestServer::start_memory(Some("admin-pw"), false);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let mut dids = Vec::new();
    for handle in ["susp-td-1.test", "susp-td-2.test"] {
        let (status, created) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({ "handle": handle, "password": "password-1234" }),
        );
        assert_eq!(status, 200);
        let did = created["did"].as_str().expect("did").to_owned();
        let (status, _) = server.post_json(
            "/xrpc/neco.pds.admin.updateAccountStatus",
            &auth_header,
            &json!({ "did": did, "action": "suspend" }),
        );
        assert_eq!(status, 200);
        dids.push(did);
    }

    let (status, body1) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": dids[0], "action": "takedown" }),
    );
    assert_eq!(status, 200, "updateAccountStatus takedown: {body1}");
    assert_eq!(body1["status"], "takendown");
    assert_eq!(body1["active"], false);

    let (status, body2) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": dids[1] },
            "takedown": { "applied": true },
        }),
    );
    assert_eq!(status, 200, "updateSubjectStatus takedown: {body2}");
    assert_eq!(body2["takedown"]["applied"], true);

    for did in &dids {
        let (status, info) = server.request(
            "GET",
            &format!("/xrpc/com.atproto.admin.getAccountInfo?did={did}"),
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(info["status"], "takendown");
        assert_eq!(info["active"], false);
    }
}

#[derive(Clone)]
struct BlockingPlcDirectory {
    inner: MemoryPlcDirectory,
    block_next: Arc<AtomicBool>,
    entered: Arc<(Mutex<bool>, std::sync::Condvar)>,
    release: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl PlcDirectoryPort for BlockingPlcDirectory {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        if self.block_next.swap(false, Ordering::SeqCst) {
            {
                let mut g = self.entered.0.lock().expect("entered lock");
                *g = true;
                self.entered.1.notify_all();
            }
            let mut g = self.release.0.lock().expect("release lock");
            while !*g {
                g = self.release.1.wait(g).expect("release wait");
            }
        }
        self.inner.submit_operation(did, operation)
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        self.inner.current_state(did)
    }

    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
        self.inner.audit_cids(did)
    }
}

impl IdentityTransport for BlockingPlcDirectory {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        self.inner.resolve_handle(handle)
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        self.inner.resolve_did(did)
    }
}

fn start_memory_with_custom_plc(plc: BlockingPlcDirectory) -> TestServer {
    let key_dir = tempfile::tempdir().expect("key tempdir");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let endpoint = format!("http://{addr}");
    let app = PdsBuilder::new(Did::new("did:web:pds.test").expect("did"))
        .jwt_secret([0x24; 32])
        .pds_endpoint(&endpoint)
        .plc_signer(Arc::new(
            PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
        ))
        .repository_key_port(Arc::new(
            FileRepositoryKeyPort::open(key_dir.path().join("repository-keys")).expect("key port"),
        ))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            plc.clone(),
            ResolutionEnvironment::Development,
        ))))
        .invite_code_required(false)
        .enable_firehose()
        .build_memory()
        .expect("build memory pds");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let thread = std::thread::spawn(move || {
        let _ = app.serve_listener_until_stopped(
            listener,
            stop_flag,
            neco_atproto_pds::stderr_connection_failure_sink(),
        );
    });
    TestServer {
        addr,
        plc: plc.inner,
        stop,
        thread: Some(thread),
        _key_dir: Some(key_dir),
        _shared_guard: Some(acquire_shared_server_guard()),
    }
}

fn register_external_did(server: &TestServer, handle: &str, signer_seed: u8) -> String {
    let (status, reserved) = server.post_json(
        "/xrpc/com.atproto.server.reserveSigningKey",
        &[],
        &json!({}),
    );
    assert_eq!(status, 200, "reserveSigningKey: {reserved}");
    let signing_key = reserved["signingKey"].as_str().expect("signingKey");
    let plc_signer = PdsSigningKey::from_bytes([signer_seed; 32]).expect("external plc signer");
    let endpoint = format!("http://{}", server.addr);
    let op = neco_atproto_identity::plc::PlcOperationBuilder::new()
        .rotation_key(
            <PdsSigningKey as neco_atproto_identity::plc::PlcSigner>::did_key(&plc_signer),
        )
        .verification_method("atproto", signing_key)
        .handle(&Handle::new(handle).expect("handle"))
        .pds_endpoint(&endpoint)
        .build_genesis()
        .and_then(|unsigned| unsigned.sign_genesis(&plc_signer))
        .expect("sign genesis");
    let state = VerifiedPlcState::from_genesis(&op).expect("genesis state");
    let did = state.did().as_str().to_owned();
    server
        .plc
        .states
        .lock()
        .expect("plc states lock")
        .insert(did.clone(), state);
    did
}

#[test]
fn signing_request_completes_during_plc_submission() {
    let plc = BlockingPlcDirectory {
        inner: MemoryPlcDirectory::default(),
        block_next: Arc::new(AtomicBool::new(false)),
        entered: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
        release: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
    };
    let server = start_memory_with_custom_plc(plc.clone());

    let (status, created1) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({ "handle": "signer-one.test", "password": "password-1234" }),
    );
    assert_eq!(status, 200, "create first account: {created1}");
    let did1 = created1["did"].as_str().expect("did1").to_owned();
    let access1 = created1["accessJwt"].as_str().expect("access1").to_owned();

    plc.block_next.store(true, Ordering::SeqCst);
    let addr = server.addr;
    let create_thread = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(addr).expect("connect create2");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("timeout");
        let body = serde_json::to_vec(&json!({
            "handle": "signer-two.test",
            "password": "password-1234",
        }))
        .expect("json");
        let req = format!(
            "POST /xrpc/com.atproto.server.createAccount HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).expect("write header");
        stream.write_all(&body).expect("write body");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).expect("read response");
        let head = String::from_utf8_lossy(&raw);
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("parse status");
        status
    });

    {
        let mut g = plc.entered.0.lock().expect("entered lock");
        while !*g {
            let (next, timed_out) = plc
                .entered
                .1
                .wait_timeout(g, Duration::from_secs(5))
                .expect("wait entered");
            assert!(!timed_out.timed_out(), "timed out waiting for PLC submit");
            g = next;
        }
    }

    let bearer = format!("Bearer {access1}");
    let (rec_status, rec_body) = server.post_json(
        "/xrpc/com.atproto.repo.createRecord",
        &[("Authorization", bearer.as_str())],
        &json!({
            "repo": did1,
            "collection": "app.bsky.feed.post",
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "signed during blocked PLC submit",
                "createdAt": "2026-12-16T00:00:00Z",
            },
        }),
    );
    assert_eq!(
        rec_status, 200,
        "createRecord must complete while PLC submission is blocked: {rec_body}"
    );

    {
        let mut g = plc.release.0.lock().expect("release lock");
        *g = true;
        plc.release.1.notify_all();
    }
    assert_eq!(create_thread.join().expect("join create2"), 200);
}

#[test]
fn did_specified_create_consumes_invite_in_commit_batch() {
    let dir = tempfile::tempdir().expect("dir");
    let plc = MemoryPlcDirectory::default();
    let server = TestServer::start_file(dir.path(), plc, Some("admin-pw"), true);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created_code) = server.post_json(
        "/xrpc/com.atproto.server.createInviteCode",
        &auth_header,
        &json!({ "useCount": 1 }),
    );
    assert_eq!(status, 200);
    let code = created_code["code"].as_str().expect("code").to_owned();

    let did1 = register_external_did(&server, "mig1.test", 0x51);
    let did2 = register_external_did(&server, "mig2.test", 0x52);
    assert_eq!(server.plc.submission_count(), 0);

    let (status1, acc1) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({
            "did": did1,
            "handle": "mig1.test",
            "password": "password-1234",
            "inviteCode": code,
        }),
    );
    assert_eq!(status1, 200, "did-specified createAccount #1: {acc1}");
    assert_eq!(acc1["did"], did1);
    assert_eq!(server.plc.submission_count(), 0);

    let (status_list, listed) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.listInviteCodes",
        &auth_header,
        None,
    );
    assert_eq!(status_list, 200);
    let c1 = listed["codes"]
        .as_array()
        .expect("codes")
        .iter()
        .find(|c| c["code"] == code)
        .expect("code present");
    assert_eq!(c1["available"], 0);
    let uses = c1["uses"].as_array().expect("uses");
    assert_eq!(uses.len(), 1);
    assert_eq!(uses[0]["usedBy"], did1);
    assert_eq!(uses[0]["state"], "consumed");

    let (status2, err2) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({
            "did": did2,
            "handle": "mig2.test",
            "password": "password-1234",
            "inviteCode": code,
        }),
    );
    assert_eq!(status2, 400, "second did-specified create: {err2}");
    assert_eq!(err2["error"], "InvalidInviteCode");
    assert_eq!(server.plc.submission_count(), 0);

    let (status_stats, stats) = server.request(
        "GET",
        "/xrpc/neco.pds.admin.getServerStats",
        &auth_header,
        None,
    );
    assert_eq!(status_stats, 200);
    assert_eq!(stats["accounts"]["total"], 1);
}

#[test]
fn disabled_invite_code_never_submits_plc_operation() {
    let server = TestServer::start_memory(Some("admin-pw"), true);
    let auth = basic_auth("admin", "admin-pw");
    let auth_header = [("Authorization", auth.as_str())];

    let (status, created) = server.post_json(
        "/xrpc/com.atproto.server.createInviteCode",
        &auth_header,
        &json!({ "useCount": 3 }),
    );
    assert_eq!(status, 200);
    let code = created["code"].as_str().expect("invite code").to_owned();

    let (status, disabled) = server.post_json(
        "/xrpc/com.atproto.admin.disableInviteCodes",
        &auth_header,
        &json!({ "codes": [code] }),
    );
    assert_eq!(status, 200);
    assert_eq!(disabled["disabledCount"], 1);

    assert_eq!(server.plc.submission_count(), 0);
    let (status, err) = server.post_json(
        "/xrpc/com.atproto.server.createAccount",
        &[],
        &json!({
            "handle": "disabled-invite.test",
            "password": "password-1234",
            "inviteCode": code,
        }),
    );
    assert_eq!(status, 400);
    assert_eq!(err["error"], "InvalidInviteCode");
    assert_eq!(server.plc.submission_count(), 0);
}

#[cfg(feature = "test-fixtures")]
mod staged_account_creation_tests {
    use super::*;
    use neco_atproto_pds::persistent_state::PersistentStateStore;
    use neco_atproto_pds::{install_account_creation_failure_hook, install_pause_hook, PausePoint};

    #[test]
    fn flush_failure_keeps_reservation_until_resume() {
        let _exclusive = acquire_exclusive_server_guard();
        let dir = tempfile::tempdir().expect("dir");
        let plc = MemoryPlcDirectory::default();
        let auth = basic_auth("admin", "admin-pw");
        let auth_header = [("Authorization", auth.as_str())];

        let code = {
            let server =
                TestServer::start_file_unlocked(dir.path(), plc.clone(), Some("admin-pw"), true);
            let (status, created_code) = server.post_json(
                "/xrpc/com.atproto.server.createInviteCode",
                &auth_header,
                &json!({ "useCount": 1 }),
            );
            assert_eq!(status, 200);
            let code = created_code["code"].as_str().expect("code").to_owned();

            let armed = Arc::new(AtomicBool::new(true));
            let armed_hook = armed.clone();
            let _hook = install_account_creation_failure_hook(move |point| {
                point == "AccountFlush" && armed_hook.swap(false, Ordering::SeqCst)
            });

            let (status, _) = server.post_json(
                "/xrpc/com.atproto.server.createAccount",
                &[],
                &json!({
                    "handle": "flush.test",
                    "password": "password-1234",
                    "inviteCode": code,
                }),
            );
            assert_eq!(status, 500);
            assert_eq!(server.plc.submission_count(), 1);

            let (status, stats) = server.request(
                "GET",
                "/xrpc/neco.pds.admin.getServerStats",
                &auth_header,
                None,
            );
            assert_eq!(status, 200);
            assert_eq!(stats["accounts"]["total"], 0);

            let (status, listed) = server.request(
                "GET",
                "/xrpc/neco.pds.admin.listInviteCodes",
                &auth_header,
                None,
            );
            assert_eq!(status, 200);
            let item = listed["codes"]
                .as_array()
                .expect("codes")
                .iter()
                .find(|c| c["code"] == code)
                .expect("code");
            assert_eq!(item["available"], 0);
            assert_eq!(item["uses"].as_array().expect("uses").len(), 1);
            assert_eq!(item["uses"][0]["state"], "reserved");
            code
        };

        {
            let store = PersistentStateStore::open(dir.path()).expect("open store");
            assert_eq!(store.all_pending_plc_geneses().expect("pending").len(), 1);
            assert!(store
                .resolve_handle("flush.test")
                .expect("resolve handle")
                .is_none());
            assert!(store.all_accounts().expect("accounts").is_empty());
        }

        let restarted = TestServer::start_file_unlocked(dir.path(), plc, Some("admin-pw"), true);
        let (status, session) = restarted.post_json(
            "/xrpc/com.atproto.server.createSession",
            &[],
            &json!({
                "identifier": "flush.test",
                "password": "password-1234",
            }),
        );
        assert_eq!(status, 200, "resumed session: {session}");
        assert_eq!(restarted.plc.submission_count(), 1);

        let (status, stats) = restarted.request(
            "GET",
            "/xrpc/neco.pds.admin.getServerStats",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        assert_eq!(stats["accounts"]["total"], 1);

        let (status, listed) = restarted.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code)
            .expect("code");
        let available = item["available"].as_u64().expect("available");
        let uses = item["uses"].as_array().expect("uses");
        assert_eq!(available, 0);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0]["state"], "consumed");
        assert_eq!(available + uses.len() as u64, 1);
        drop(restarted);

        let store = PersistentStateStore::open(dir.path()).expect("reopen store");
        assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
    }

    #[test]
    fn concurrent_creates_consume_single_use_invite_once() {
        let server = Arc::new(TestServer::start_memory(Some("admin-pw"), true));
        let auth = basic_auth("admin", "admin-pw");
        let auth_header = [("Authorization", auth.as_str())];

        let (status, created_code) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 1 }),
        );
        assert_eq!(status, 200);
        let code = created_code["code"].as_str().expect("code").to_owned();

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = ["race-a.test", "race-b.test"]
            .into_iter()
            .map(|handle| {
                let server = Arc::clone(&server);
                let code = code.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    server.post_json(
                        "/xrpc/com.atproto.server.createAccount",
                        &[],
                        &json!({
                            "handle": handle,
                            "password": "password-1234",
                            "inviteCode": code,
                        }),
                    )
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("join racer"))
            .collect();
        let ok_count = results.iter().filter(|(s, _)| *s == 200).count();
        let rejected: Vec<_> = results.iter().filter(|(s, _)| *s == 400).collect();
        assert_eq!(ok_count, 1, "results: {results:?}");
        assert_eq!(rejected.len(), 1, "results: {results:?}");
        assert_eq!(rejected[0].1["error"], "InvalidInviteCode");
        assert_eq!(server.plc.submission_count(), 1);

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code)
            .expect("code");
        assert_eq!(item["available"], 0);
        let uses = item["uses"].as_array().expect("uses");
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0]["state"], "consumed");
    }

    #[test]
    fn reservation_is_returned_when_cancelled_before_submission() {
        let _exclusive = acquire_exclusive_server_guard();
        let dir = tempfile::tempdir().expect("dir");
        let plc = MemoryPlcDirectory::default();
        let server = TestServer::start_file_unlocked(dir.path(), plc, Some("admin-pw"), true);
        let auth = basic_auth("admin", "admin-pw");
        let auth_header = [("Authorization", auth.as_str())];

        let (status, created_code) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 1 }),
        );
        assert_eq!(status, 200);
        let code = created_code["code"].as_str().expect("code").to_owned();

        let armed = Arc::new(AtomicBool::new(true));
        let armed_hook = armed.clone();
        let _hook = install_account_creation_failure_hook(move |point| {
            point == "ReservedBeforeSubmit" && armed_hook.swap(false, Ordering::SeqCst)
        });

        let (status, _) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "cancelled.test",
                "password": "password-1234",
                "inviteCode": code,
            }),
        );
        assert_eq!(status, 500);
        assert_eq!(server.plc.submission_count(), 0);

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code)
            .expect("code");
        assert_eq!(item["available"], 1);
        assert!(item["uses"].as_array().expect("uses").is_empty());

        let (status, retry) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "cancelled.test",
                "password": "password-1234",
                "inviteCode": code,
            }),
        );
        assert_eq!(status, 200, "retry with same invite: {retry}");
        assert_eq!(server.plc.submission_count(), 1);

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code)
            .expect("code");
        assert_eq!(item["available"], 0);
        assert_eq!(item["uses"].as_array().expect("uses").len(), 1);
        assert_eq!(item["uses"][0]["state"], "consumed");
        drop(server);

        let store = PersistentStateStore::open(dir.path()).expect("open store");
        assert!(store.all_pending_plc_geneses().expect("pending").is_empty());
    }

    #[test]
    fn invite_use_state_is_listed_as_reserved_then_consumed() {
        let _exclusive = acquire_exclusive_server_guard();
        let server = TestServer::start_memory_unlocked(Some("admin-pw"), true);
        let auth = basic_auth("admin", "admin-pw");
        let auth_header = [("Authorization", auth.as_str())];

        let (status, created1) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 1 }),
        );
        assert_eq!(status, 200);
        let code1 = created1["code"].as_str().expect("code1").to_owned();

        let (status, created2) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 1 }),
        );
        assert_eq!(status, 200);
        let code2 = created2["code"].as_str().expect("code2").to_owned();

        let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let armed = Arc::new(AtomicBool::new(true));
        {
            let entered_h = Arc::clone(&entered);
            let release_h = Arc::clone(&release);
            let armed_h = Arc::clone(&armed);
            let _pause = install_pause_hook(move |point| {
                if point == PausePoint::PlcSubmitting && armed_h.swap(false, Ordering::SeqCst) {
                    {
                        let mut g = entered_h.0.lock().expect("entered lock");
                        *g = true;
                        entered_h.1.notify_all();
                    }
                    let mut g = release_h.0.lock().expect("release lock");
                    while !*g {
                        g = release_h.1.wait(g).expect("release wait");
                    }
                }
            });

            let addr = server.addr;
            let code1_req = code1.clone();
            let worker = std::thread::spawn(move || {
                let mut stream = TcpStream::connect(addr).expect("connect");
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .expect("timeout");
                let body = serde_json::to_vec(&json!({
                    "handle": "state-vis.test",
                    "password": "password-1234",
                    "inviteCode": code1_req,
                }))
                .expect("json");
                let req = format!(
                    "POST /xrpc/com.atproto.server.createAccount HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                stream.write_all(req.as_bytes()).expect("write header");
                stream.write_all(&body).expect("write body");
                let mut raw = Vec::new();
                stream.read_to_end(&mut raw).expect("read");
                let status: u16 = String::from_utf8_lossy(&raw)
                    .lines()
                    .next()
                    .expect("line")
                    .split_whitespace()
                    .nth(1)
                    .expect("code")
                    .parse()
                    .expect("status");
                status
            });

            {
                let mut g = entered.0.lock().expect("entered");
                while !*g {
                    let (next, timed_out) = entered
                        .1
                        .wait_timeout(g, Duration::from_secs(5))
                        .expect("wait");
                    assert!(
                        !timed_out.timed_out(),
                        "timed out waiting for PlcSubmitting"
                    );
                    g = next;
                }
            }

            let (status, listed) = server.request(
                "GET",
                "/xrpc/neco.pds.admin.listInviteCodes",
                &auth_header,
                None,
            );
            assert_eq!(status, 200);
            let item = listed["codes"]
                .as_array()
                .expect("codes")
                .iter()
                .find(|c| c["code"] == code1)
                .expect("code1");
            assert_eq!(item["available"], 0);
            assert_eq!(item["uses"].as_array().expect("uses").len(), 1);
            assert_eq!(item["uses"][0]["state"], "reserved");

            {
                let mut g = release.0.lock().expect("release");
                *g = true;
                release.1.notify_all();
            }
            assert_eq!(worker.join().expect("join worker"), 200);
        }

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code1)
            .expect("code1");
        assert_eq!(item["available"], 0);
        assert_eq!(item["uses"].as_array().expect("uses").len(), 1);
        assert_eq!(item["uses"][0]["state"], "consumed");

        let fail_armed = Arc::new(AtomicBool::new(true));
        let fail_hook_flag = fail_armed.clone();
        let _fail = install_account_creation_failure_hook(move |point| {
            point == "ReservedBeforeSubmit" && fail_hook_flag.swap(false, Ordering::SeqCst)
        });
        let (status, _) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "state-vis-2.test",
                "password": "password-1234",
                "inviteCode": code2,
            }),
        );
        assert_eq!(status, 500);

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item2 = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code2)
            .expect("code2");
        assert_eq!(item2["available"], 1);
        assert!(item2["uses"].as_array().expect("uses").is_empty());
    }

    #[test]
    fn concurrent_confirmations_are_serialized() {
        let _exclusive = acquire_exclusive_server_guard();
        let dir = tempfile::tempdir().expect("dir");
        let plc = MemoryPlcDirectory::default();
        let server = Arc::new(TestServer::start_file_unlocked(
            dir.path(),
            plc,
            Some("admin-pw"),
            false,
        ));

        let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let armed = Arc::new(AtomicBool::new(true));
        let entered_h = Arc::clone(&entered);
        let release_h = Arc::clone(&release);
        let armed_h = Arc::clone(&armed);
        let _pause = install_pause_hook(move |point| {
            if point == PausePoint::ConfirmationSequenced && armed_h.swap(false, Ordering::SeqCst) {
                {
                    let mut g = entered_h.0.lock().expect("entered");
                    *g = true;
                    entered_h.1.notify_all();
                }
                let mut g = release_h.0.lock().expect("release");
                while !*g {
                    g = release_h.1.wait(g).expect("wait");
                }
            }
        });

        let s1 = Arc::clone(&server);
        let t1 = std::thread::spawn(move || {
            s1.post_json(
                "/xrpc/com.atproto.server.createAccount",
                &[],
                &json!({ "handle": "conf1.test", "password": "password-1234" }),
            )
        });

        {
            let mut g = entered.0.lock().expect("entered");
            while !*g {
                let (next, timed_out) = entered
                    .1
                    .wait_timeout(g, Duration::from_secs(5))
                    .expect("wait");
                assert!(
                    !timed_out.timed_out(),
                    "timed out waiting for ConfirmationSequenced"
                );
                g = next;
            }
        }

        let finished2 = Arc::new(AtomicBool::new(false));
        let finished2_flag = Arc::clone(&finished2);
        let s2 = Arc::clone(&server);
        let t2 = std::thread::spawn(move || {
            let res = s2.post_json(
                "/xrpc/com.atproto.server.createAccount",
                &[],
                &json!({ "handle": "conf2.test", "password": "password-1234" }),
            );
            finished2_flag.store(true, Ordering::SeqCst);
            res
        });

        std::thread::sleep(Duration::from_millis(80));
        assert!(
            !finished2.load(Ordering::SeqCst),
            "second confirmation must block behind first confirmation"
        );

        {
            let mut g = release.0.lock().expect("release");
            *g = true;
            release.1.notify_all();
        }
        let r1 = t1.join().expect("join t1");
        let r2 = t2.join().expect("join t2");
        assert_eq!(r1.0, 200, "first create: {:?}", r1.1);
        assert_eq!(r2.0, 200, "second create: {:?}", r2.1);

        drop(server);
        let store = PersistentStateStore::open(dir.path()).expect("open store");
        let events = store.all_events().expect("all events");
        let seqs: Vec<u64> = events.iter().map(|ev| ev.cursor()).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(store.resolve_handle("conf1.test").expect("h1").is_some());
        assert!(store.resolve_handle("conf2.test").expect("h2").is_some());
        assert_eq!(store.all_accounts().expect("accounts").len(), 2);
    }

    #[test]
    fn invite_read_interleaving_keeps_reservation() {
        let _exclusive = acquire_exclusive_server_guard();
        let server = Arc::new(TestServer::start_memory_unlocked(Some("admin-pw"), true));
        let auth = basic_auth("admin", "admin-pw");
        let auth_header = [("Authorization", auth.as_str())];

        let (status, created_code) = server.post_json(
            "/xrpc/com.atproto.server.createInviteCode",
            &auth_header,
            &json!({ "useCount": 2 }),
        );
        assert_eq!(status, 200);
        let code = created_code["code"].as_str().expect("code").to_owned();

        let entered = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let armed = Arc::new(AtomicBool::new(true));
        let entered_h = Arc::clone(&entered);
        let release_h = Arc::clone(&release);
        let armed_h = Arc::clone(&armed);
        let _pause = install_pause_hook(move |point| {
            if point == PausePoint::InviteRead && armed_h.swap(false, Ordering::SeqCst) {
                {
                    let mut g = entered_h.0.lock().expect("entered");
                    *g = true;
                    entered_h.1.notify_all();
                }
                let mut g = release_h.0.lock().expect("release");
                while !*g {
                    g = release_h.1.wait(g).expect("wait");
                }
            }
        });

        let s1 = Arc::clone(&server);
        let code1 = code.clone();
        let t1 = std::thread::spawn(move || {
            s1.post_json(
                "/xrpc/com.atproto.server.createAccount",
                &[],
                &json!({
                    "handle": "interleave1.test",
                    "password": "password-1234",
                    "inviteCode": code1,
                }),
            )
        });

        {
            let mut g = entered.0.lock().expect("entered");
            while !*g {
                let (next, timed_out) = entered
                    .1
                    .wait_timeout(g, Duration::from_secs(5))
                    .expect("wait");
                assert!(!timed_out.timed_out(), "timed out waiting for InviteRead");
                g = next;
            }
        }

        let finished_disable = Arc::new(AtomicBool::new(false));
        let finished_disable_flag = Arc::clone(&finished_disable);
        let s2 = Arc::clone(&server);
        let code2 = code.clone();
        let auth2 = auth.clone();
        let t2 = std::thread::spawn(move || {
            let res = s2.post_json(
                "/xrpc/com.atproto.admin.disableInviteCodes",
                &[("Authorization", auth2.as_str())],
                &json!({ "codes": [code2] }),
            );
            finished_disable_flag.store(true, Ordering::SeqCst);
            res
        });

        std::thread::sleep(Duration::from_millis(80));
        assert!(
            !finished_disable.load(Ordering::SeqCst),
            "disableInviteCodes must wait until InviteRead reservation transaction commits"
        );

        {
            let mut g = release.0.lock().expect("release");
            *g = true;
            release.1.notify_all();
        }
        let r1 = t1.join().expect("join create");
        let r2 = t2.join().expect("join disable");
        assert_eq!(r1.0, 200, "create: {:?}", r1.1);
        assert_eq!(r2.0, 200, "disable: {:?}", r2.1);

        let (status, listed) = server.request(
            "GET",
            "/xrpc/neco.pds.admin.listInviteCodes",
            &auth_header,
            None,
        );
        assert_eq!(status, 200);
        let item = listed["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .find(|c| c["code"] == code)
            .expect("code");
        assert_eq!(item["disabled"], true);
        let available = item["available"].as_u64().expect("available");
        let uses = item["uses"].as_array().expect("uses");
        assert_eq!(available, 1);
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0]["state"], "consumed");
        assert_eq!(available + uses.len() as u64, 2);

        let (status, err) = server.post_json(
            "/xrpc/com.atproto.server.createAccount",
            &[],
            &json!({
                "handle": "interleave2.test",
                "password": "password-1234",
                "inviteCode": code,
            }),
        );
        assert_eq!(status, 400);
        assert_eq!(err["error"], "InvalidInviteCode");
    }
}
