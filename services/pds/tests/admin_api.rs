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
use neco_atproto_pds::PdsBuilder;
use serde_json::{json, Value};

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
        let bytes = serde_json::to_vec(doc.raw()).expect("encode doc");
        Ok(ResolutionObservation::new(
            "resolve_did",
            "memory-plc",
            bytes,
            SourceKind::Plc,
        ))
    }
}

struct TestServer {
    addr: SocketAddr,
    plc: MemoryPlcDirectory,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    _key_dir: Option<tempfile::TempDir>,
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
        let app = builder.build_memory().expect("build memory pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(listener, stop_flag);
        });
        Self {
            addr,
            plc,
            stop,
            thread: Some(thread),
            _key_dir: Some(key_dir),
        }
    }

    fn start_file(
        data_dir: &Path,
        plc: MemoryPlcDirectory,
        admin_password: Option<&str>,
        invite_code_required: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let endpoint = format!("http://{addr}");
        let mut builder = PdsBuilder::new(Did::new("did:web:pds.test").expect("did"))
            .jwt_secret([0x24; 32])
            .pds_endpoint(&endpoint)
            .data_dir(data_dir)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x33; 32]).expect("plc signer"),
            ))
            .repository_key_port(Arc::new(
                FileRepositoryKeyPort::open(data_dir.join("repository-keys")).expect("key port"),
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
        let app = builder.build_file().expect("build file pds");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let _ = app.serve_listener_until_stopped(listener, stop_flag);
        });
        Self {
            addr,
            plc,
            stop,
            thread: Some(thread),
            _key_dir: None,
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
    for header in [
        None,
        Some(wrong_pass.as_str()),
        Some(wrong_user.as_str()),
        Some("Bearer s3cr3t"),
        Some("DPoP s3cr3t"),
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
        .map(|a| a["did"].as_str().unwrap().to_owned())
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

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "activate" }),
    );
    assert_eq!(status, 403);

    let (status, body) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "suspend" }),
    );
    assert_eq!(status, 200, "suspend: {body}");
    assert_eq!(body["status"], "suspended");
    assert_eq!(body["active"], false);

    let (status, _) = server.post_json(
        "/xrpc/neco.pds.admin.updateAccountStatus",
        &auth_header,
        &json!({ "did": did, "action": "takedown" }),
    );
    assert_eq!(status, 403);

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

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
            "takedown": { "applied": true },
            "deactivated": { "applied": true },
        }),
    );
    assert_eq!(status, 400);

    let (status, _) = server.post_json(
        "/xrpc/com.atproto.admin.updateSubjectStatus",
        &auth_header,
        &json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
        }),
    );
    assert_eq!(status, 400);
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
            status, 403,
            "user self-activate must fail while {expected_status}"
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
        let (status, err) = server.post_json(
            "/xrpc/com.atproto.admin.updateSubjectStatus",
            &admin_header,
            &json!({
                "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": did },
                "takedown": { "applied": takedown_val },
                "deactivated": { "applied": deactivated_val },
            }),
        );
        assert_eq!(status, 400, "simultaneous fields must fail: {err}");
        assert_eq!(err["error"], "InvalidRequest");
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
