#![cfg(feature = "test-fixtures")]

//! PDS の主要 endpoint を検証する e2e テスト。
//! account 作成から repo / blob 操作、認証破棄までの一連の流れを検証する。

use neco_atproto_server_core::json::JsonValueExt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use neco_atproto_core::Did;
use neco_atproto_pds::{EmailTokenDeliveryPort, PdsBuilder};
use neco_atproto_repo::commit_verify::SigningKey;
use neco_atproto_repo::{
    verify_record_proof_car, CarArchive, CurrentHeadSnapshot, RecordProofLimits, RecordProofOutcome,
};
use neco_atproto_server_core::http_host::IntoResponse;
use necoherence::exact_json::JsonValue;

struct TestClient {}

impl TestClient {
    fn new() -> Self {
        Self {}
    }

    fn get(&self, url: String) -> TestRequest<'_> {
        TestRequest::new("GET", url)
    }

    fn post(&self, url: String) -> TestRequest<'_> {
        TestRequest::new("POST", url)
    }
}

struct TestRequest<'a> {
    method: &'static str,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> TestRequest<'a> {
    fn new(method: &'static str, url: String) -> Self {
        Self {
            method,
            url,
            headers: Vec::new(),
            body: Vec::new(),
            _marker: std::marker::PhantomData,
        }
    }

    fn header(mut self, key: &str, value: impl ToString) -> Self {
        self.headers.push((key.to_owned(), value.to_string()));
        self
    }

    fn body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }

    fn send(self) -> Result<TestResponse, String> {
        let (host_port, path) = split_http_url(&self.url)?;
        let mut stream = TcpStream::connect(&host_port).map_err(|err| err.to_string())?;
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .map_err(|err| err.to_string())?;
        let host = host_port
            .split_once(':')
            .map(|(host, _)| host)
            .unwrap_or(host_port.as_str());
        write!(
            stream,
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.method,
            path,
            host,
            self.body.len()
        )
        .map_err(|err| err.to_string())?;
        for (key, value) in &self.headers {
            write!(stream, "{key}: {value}\r\n").map_err(|err| err.to_string())?;
        }
        stream.write_all(b"\r\n").map_err(|err| err.to_string())?;
        stream
            .write_all(&self.body)
            .map_err(|err| err.to_string())?;

        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .map_err(|err| err.to_string())?;
        parse_http_response(&bytes)
    }
}

fn split_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL: {url}"))?;
    let (host_port, path) = rest
        .split_once('/')
        .map(|(host, path)| (host.to_owned(), format!("/{path}")))
        .unwrap_or_else(|| (rest.to_owned(), "/".to_owned()));
    Ok((host_port, path))
}

fn parse_http_response(bytes: &[u8]) -> Result<TestResponse, String> {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "HTTP response header terminator not found".to_owned())?;
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|err| err.to_string())?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("HTTP status not found: {header}"))?;
    Ok(TestResponse {
        status: TestStatus(status),
        body: bytes[header_end + 4..].to_vec(),
    })
}

struct TestResponse {
    status: TestStatus,
    body: Vec<u8>,
}

impl TestResponse {
    fn status(&self) -> TestStatus {
        self.status
    }

    fn bytes(self) -> Result<Vec<u8>, String> {
        Ok(self.body)
    }

    fn text(self) -> Result<String, String> {
        String::from_utf8(self.body).map_err(|err| err.to_string())
    }
}

#[derive(Clone, Copy)]
struct TestStatus(u16);

impl TestStatus {
    fn is_success(self) -> bool {
        (200..300).contains(&self.0)
    }

    fn is_client_error(self) -> bool {
        (400..500).contains(&self.0)
    }
}

impl std::fmt::Display for TestStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

fn json_string(v: &JsonValue, key: &str) -> String {
    match v {
        JsonValue::Obj(entries) => entries
            .iter()
            .find_map(|(k, val)| {
                if k == key {
                    if let JsonValue::Str(s) = val {
                        Some(s.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .unwrap_or_else(|| panic!("key {key} not found in {v:?}")),
        _ => panic!("expected object, got {v:?}"),
    }
}

fn build_request_body(value: &JsonValue) -> Vec<u8> {
    necoherence::semantic_codegen_runtime::encode_json(value)
        .expect("json encode")
        .into_bytes()
}

fn obj_get<'a>(v: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    match v {
        JsonValue::Obj(entries) => entries
            .iter()
            .find_map(|(k, val)| if k == key { Some(val) } else { None }),
        _ => None,
    }
}

fn extract_blob_cid(v: &JsonValue) -> Option<String> {
    let blob = obj_get(v, "blob")?;
    let r = obj_get(blob, "ref")?;
    match r {
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Obj(_) => match obj_get(r, "$link")? {
            JsonValue::Str(s) => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

fn wait_ready(client: &TestClient, endpoint: &str) {
    for _ in 0..100 {
        if client
            .get(format!("{endpoint}/xrpc/com.atproto.server.describeServer"))
            .send()
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("PDS not ready");
}

fn assert_ok(resp: TestResponse, ctx: &str) -> JsonValue {
    let status = resp.status();
    let body = resp.bytes().expect("read body");
    assert!(
        status.is_success(),
        "{ctx}: status={status}, body={}",
        String::from_utf8_lossy(&body)
    );
    if body.is_empty() {
        return JsonValue::Null;
    }
    let text = std::str::from_utf8(&body).unwrap_or_else(|e| panic!("{ctx}: utf8 error: {e:?}"));
    necoherence::exact_json::parse_json_text(text)
        .unwrap_or_else(|e| panic!("{ctx}: json parse error: {e:?}"))
}

fn spawn_pds() -> (String, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let server_did = Did::new("did:web:localhost").expect("did");
    let jwt_secret = [42u8; 32];
    let app = PdsBuilder::new(server_did)
        .jwt_secret(jwt_secret)
        .pds_endpoint(&endpoint)
        .enable_firehose()
        .build_test_fixture();
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve");
    });
    (endpoint, port)
}

fn create_account_and_session(client: &TestClient, endpoint: &str) -> (String, String) {
    let body = build_request_body(&JsonValue::Obj(vec![
        ("handle".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    let v = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .expect("send createAccount"),
        "createAccount",
    );
    let did = json_string(&v, "did");

    let body = build_request_body(&JsonValue::Obj(vec![
        ("identifier".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    let v = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createSession"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .expect("send createSession"),
        "createSession",
    );
    let access_jwt = json_string(&v, "accessJwt");
    (did, access_jwt)
}

#[derive(Clone, Default)]
struct CapturingDeletionToken {
    token: Arc<Mutex<Option<String>>>,
}

impl EmailTokenDeliveryPort for CapturingDeletionToken {
    fn deliver(
        &self,
        _purpose: neco_atproto_pds::EmailTokenPurpose,
        _did: &Did,
        _email: &str,
        token: &str,
        _expires_at: u64,
    ) -> Result<(), String> {
        *self.token.lock().expect("deletion token") = Some(token.to_owned());
        Ok(())
    }
}

#[test]
fn deletion_token_is_distinct_one_use_and_revokes_all_credentials() {
    let directory = tempfile::tempdir().expect("data directory");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let endpoint = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("local address").port()
    );
    let delivery = CapturingDeletionToken::default();
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .pds_endpoint(&endpoint)
        .data_dir(directory.path())
        .email_token_delivery(Arc::new(delivery.clone()))
        .build_file_test_fixture()
        .expect("file PDS");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    let client = TestClient::new();
    wait_ready(&client, &endpoint);
    let account = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
            .header("content-type", "application/json")
            .body(build_request_body(&JsonValue::Obj(vec![
                ("handle".into(), JsonValue::Str("delete.test".into())),
                ("email".into(), JsonValue::Str("delete@example.test".into())),
                ("password".into(), JsonValue::Str("secret".into())),
            ])))
            .send()
            .expect("create deletion account"),
        "create deletion account",
    );
    let did = json_string(&account, "did");
    let access = json_string(&account, "accessJwt");
    assert_ok(
        client
            .post(format!(
                "{endpoint}/xrpc/com.atproto.server.requestAccountDelete"
            ))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .expect("request account delete"),
        "request account delete",
    );
    let token = delivery
        .token
        .lock()
        .expect("deletion token")
        .clone()
        .expect("delivered deletion token");
    assert_ne!(token, access);
    let delete_body = |token: String| {
        build_request_body(&JsonValue::Obj(vec![
            ("did".into(), JsonValue::Str(did.clone())),
            ("password".into(), JsonValue::Str("secret".into())),
            ("token".into(), JsonValue::Str(token)),
        ]))
    };
    let bearer_substitution = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.deleteAccount"))
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .body(delete_body(access.clone()))
        .send()
        .expect("bearer substitution");
    assert!(bearer_substitution.status().is_client_error());
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.deleteAccount"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(delete_body(token.clone()))
            .send()
            .expect("delete account"),
        "delete account",
    );
    for response in [
        client
            .get(format!("{endpoint}/xrpc/com.atproto.server.getSession"))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .expect("revoked session"),
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.deleteAccount"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(delete_body(token))
            .send()
            .expect("reused deletion token"),
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createSession"))
            .header("content-type", "application/json")
            .body(build_request_body(&JsonValue::Obj(vec![
                ("identifier".into(), JsonValue::Str("delete.test".into())),
                ("password".into(), JsonValue::Str("secret".into())),
            ])))
            .send()
            .expect("revoked password"),
    ] {
        assert!(response.status().is_client_error());
    }
}

#[test]
fn apply_writes_and_sync_get_record_share_the_durable_head() {
    let (endpoint, _) = spawn_pds();
    let client = TestClient::new();
    wait_ready(&client, &endpoint);
    let (did, access) = create_account_and_session(&client, &endpoint);
    let record = |text: &str| {
        JsonValue::Obj(vec![
            ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
            ("text".into(), JsonValue::Str(text.to_owned())),
            (
                "createdAt".into(),
                JsonValue::Str("2026-07-17T00:00:00Z".to_owned()),
            ),
        ])
    };
    let write = |kind: &str, rkey: &str, value: Option<JsonValue>| {
        let mut fields = vec![
            ("$type".into(), JsonValue::Str(kind.to_owned())),
            (
                "collection".into(),
                JsonValue::Str("app.bsky.feed.post".into()),
            ),
            ("rkey".into(), JsonValue::Str(rkey.to_owned())),
        ];
        if let Some(value) = value {
            fields.push(("value".into(), value));
        }
        JsonValue::Obj(fields)
    };
    let body = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        ("validate".into(), JsonValue::Bool(true)),
        (
            "writes".into(),
            JsonValue::Arr(vec![
                write(
                    "com.atproto.repo.applyWrites#create",
                    "kept",
                    Some(record("first")),
                ),
                write(
                    "com.atproto.repo.applyWrites#create",
                    "removed",
                    Some(record("temporary")),
                ),
                write(
                    "com.atproto.repo.applyWrites#update",
                    "kept",
                    Some(record("second")),
                ),
                write("com.atproto.repo.applyWrites#delete", "removed", None),
            ]),
        ),
    ]));
    let output = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.applyWrites"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .expect("apply writes"),
        "applyWrites",
    );
    let results = obj_get(&output, "results")
        .and_then(JsonValue::as_array)
        .expect("apply results");
    assert_eq!(results.len(), 4);
    let record_cid = obj_get(&results[2], "cid")
        .and_then(JsonValue::as_str)
        .map(|value| neco_atproto_core::Cid::new(value).expect("record CID"))
        .expect("updated record CID");

    let inclusion = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.sync.getRecord?did={did}&collection=app.bsky.feed.post&rkey=kept"
        ))
        .send()
        .expect("inclusion proof");
    let inclusion_status = inclusion.status();
    let inclusion = inclusion.bytes().expect("inclusion CAR");
    assert!(
        inclusion_status.is_success(),
        "inclusion status={inclusion_status}, body={}",
        String::from_utf8_lossy(&inclusion)
    );
    let archive = CarArchive::from_bytes(&inclusion).expect("proof archive");
    let commit = archive.roots().first().expect("proof root").clone();
    let snapshot =
        CurrentHeadSnapshot::verify(archive.blockstore(), &did, commit, "e2e-durable-head")
            .expect("verified current head");
    let key = SigningKey::new(
        neco_atproto_identity::KeyAlgorithm::Secp256k1,
        &neco_secp::SecretKey::from_bytes([0x51; 32])
            .expect("fixture secret")
            .public_key()
            .expect("fixture public key")
            .to_sec1_bytes(),
    )
    .expect("fixture signing key");
    let limits = RecordProofLimits {
        max_total_bytes: 4 * 1024 * 1024,
        max_block_count: 4_096,
        max_block_bytes: 1024 * 1024,
        max_depth: 128,
    };
    verify_record_proof_car(
        &inclusion,
        &snapshot,
        &snapshot,
        "app.bsky.feed.post/kept",
        RecordProofOutcome::Inclusion(record_cid),
        &key,
        limits,
    )
    .expect("inclusion verifies");

    let exclusion = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.sync.getRecord?did={did}&collection=app.bsky.feed.post&rkey=removed"
        ))
        .send()
        .expect("exclusion proof");
    assert!(exclusion.status().is_success());
    let exclusion = exclusion.bytes().expect("exclusion CAR");
    verify_record_proof_car(
        &exclusion,
        &snapshot,
        &snapshot,
        "app.bsky.feed.post/removed",
        RecordProofOutcome::Exclusion,
        &key,
        limits,
    )
    .expect("exclusion verifies");
}

#[test]
fn account_lifecycle_routes_publish_typed_state_changes() {
    let directory = tempfile::tempdir().expect("data directory");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local address").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .pds_endpoint(&endpoint)
        .data_dir(directory.path())
        .enable_firehose()
        .build_file_test_fixture()
        .expect("file PDS");
    let durable_store = app.persistent_state().expect("durable store");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    let client = TestClient::new();
    wait_ready(&client, &endpoint);
    let (did, access) = create_account_and_session(&client, &endpoint);
    let record = JsonValue::Obj(vec![
        ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
        ("text".into(), JsonValue::Str("lifecycle head".into())),
        (
            "createdAt".into(),
            JsonValue::Str("2026-07-17T00:00:00Z".into()),
        ),
    ]);
    let create = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("lifecycle".into())),
        ("record".into(), record),
    ]));
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(create)
            .send()
            .expect("create lifecycle record"),
        "create lifecycle record",
    );
    let blob = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.uploadBlob"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/octet-stream")
            .body(b"lifecycle blob".to_vec())
            .send()
            .expect("upload lifecycle blob"),
        "upload lifecycle blob",
    );
    let blob_cid = extract_blob_cid(&blob).expect("lifecycle blob CID");
    for body in [
        br#"{"deleteAfter":"invalid"}"#.as_slice(),
        br#"{"deleteAfter":123}"#.as_slice(),
    ] {
        let response = client
            .post(format!(
                "{endpoint}/xrpc/com.atproto.server.deactivateAccount"
            ))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(body.to_vec())
            .send()
            .expect("invalid deactivate input");
        assert!(response.status().is_client_error());
    }
    let mismatched_delete = build_request_body(&JsonValue::Obj(vec![
        (
            "did".into(),
            JsonValue::Str("did:plc:differentaccount".into()),
        ),
        ("password".into(), JsonValue::Str("secret".into())),
        ("token".into(), JsonValue::Str(access.clone())),
    ]));
    let response = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.deleteAccount"))
        .header("authorization", format!("Bearer {access}"))
        .header("content-type", "application/json")
        .body(mismatched_delete)
        .send()
        .expect("mismatched delete account");
    assert!(response.status().is_client_error());
    let mut firehose = connect_subscribe_repos(port);
    let mut active_status = None;

    for expected_active in [false, true] {
        let (route, body) = if expected_active {
            ("activateAccount", b"".as_slice())
        } else {
            ("deactivateAccount", b"{}".as_slice())
        };
        let response = client
            .post(format!("{endpoint}/xrpc/com.atproto.server.{route}"))
            .header("authorization", format!("Bearer {access}"))
            .header("content-type", "application/json")
            .body(body.to_vec())
            .send()
            .expect("lifecycle request");
        assert_ok(response, route);

        let status = client
            .get(format!(
                "{endpoint}/xrpc/com.atproto.server.checkAccountStatus"
            ))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .expect("check account status");
        let status = assert_ok(status, "checkAccountStatus");
        assert_eq!(
            status.get("activated").and_then(JsonValue::as_bool),
            Some(expected_active)
        );
        let repo = client
            .get(format!(
                "{endpoint}/xrpc/com.atproto.sync.getRepo?did={did}"
            ))
            .send()
            .expect("public repo availability");
        let record = client
            .get(format!(
                "{endpoint}/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=lifecycle"
            ))
            .send()
            .expect("public record availability");
        let blob = client
            .get(format!(
                "{endpoint}/xrpc/com.atproto.sync.getBlob?did={did}&cid={blob_cid}"
            ))
            .send()
            .expect("public blob availability");
        assert_eq!(repo.status().is_success(), expected_active);
        assert_eq!(record.status().is_success(), expected_active);
        assert_eq!(blob.status().is_success(), expected_active);
        if expected_active {
            active_status = Some(status.clone());
        }

        if expected_active {
            let identity_frame =
                neco_atproto_sync::split_frame(&read_ws_binary_frame(&mut firehose))
                    .expect("typed identity frame");
            let identity = neco_atproto_sync::decode::SyncEvent::decode(identity_frame)
                .expect("vendored identity event decode");
            let neco_atproto_sync::decode::SyncEvent::Identity(identity) = identity else {
                panic!("expected identity event");
            };
            assert_eq!(identity.did().as_str(), did);
        }
        let frame = neco_atproto_sync::split_frame(&read_ws_binary_frame(&mut firehose))
            .expect("typed account frame");
        let event = neco_atproto_sync::decode::SyncEvent::decode(frame.clone())
            .expect("vendored account event decode");
        let neco_atproto_sync::decode::SyncEvent::Account(account) = event else {
            panic!("expected account event");
        };
        assert_eq!(account.did().as_str(), did);
        assert_eq!(account.active(), expected_active);
        if expected_active {
            assert_eq!(account.status(), None);
            let payload = neco_cbor::decode_dag(frame.payload()).expect("account DAG-CBOR");
            assert!(payload.get("status").is_none(), "status must be omitted");
            let commit_frame = neco_atproto_sync::split_frame(&read_ws_binary_frame(&mut firehose))
                .expect("typed commit frame");
            let commit = neco_atproto_sync::decode::SyncEvent::decode(commit_frame)
                .expect("vendored commit event decode");
            let neco_atproto_sync::decode::SyncEvent::Commit(commit) = commit else {
                panic!("expected commit event");
            };
            assert_eq!(commit.repo().as_str(), did);
        }
    }
    send_ws_close(&mut firehose);
    let durable_events = durable_store.all_events().expect("durable events");
    assert_eq!(
        durable_events[durable_events.len() - 3..]
            .iter()
            .map(neco_atproto_pds::persistent_state::DurableEvent::kind)
            .collect::<Vec<_>>(),
        vec!["#identity", "#account", "#commit"]
    );
    let activation_receipts = durable_store
        .all_activation_event_receipts()
        .expect("activation receipts");
    let activation_receipt = activation_receipts
        .values()
        .next()
        .expect("activation receipt");
    assert!(!activation_receipt.identity().is_empty());

    let bob_account = build_request_body(&JsonValue::Obj(vec![
        ("handle".into(), JsonValue::Str("bob.test".into())),
        ("password".into(), JsonValue::Str("other-secret".into())),
    ]));
    let bob = assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
            .header("content-type", "application/json")
            .body(bob_account)
            .send()
            .expect("create other account"),
        "create other account",
    );
    let bob_did = json_string(&bob, "did");
    let bob_access = json_string(&bob, "accessJwt");
    let bob_record = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(bob_did)),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("isolation".into())),
        (
            "record".into(),
            JsonValue::Obj(vec![
                ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                ("text".into(), JsonValue::Str("other account".into())),
                (
                    "createdAt".into(),
                    JsonValue::Str("2026-07-17T00:00:00Z".into()),
                ),
            ]),
        ),
    ]));
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
            .header("authorization", format!("Bearer {bob_access}"))
            .header("content-type", "application/json")
            .body(bob_record)
            .send()
            .expect("create other account record"),
        "create other account record",
    );
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.uploadBlob"))
            .header("authorization", format!("Bearer {bob_access}"))
            .header("content-type", "application/octet-stream")
            .body(b"other account blob".to_vec())
            .send()
            .expect("upload other account blob"),
        "upload other account blob",
    );
    let unchanged = assert_ok(
        client
            .get(format!(
                "{endpoint}/xrpc/com.atproto.server.checkAccountStatus"
            ))
            .header("authorization", format!("Bearer {access}"))
            .send()
            .expect("check isolated account status"),
        "check isolated account status",
    );
    assert_eq!(Some(unchanged), active_status);
}

fn connect_subscribe_repos(port: u16) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("ws tcp connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .expect("set write timeout");

    let request = "\
GET /xrpc/com.atproto.sync.subscribeRepos HTTP/1.1\r\n\
Host: 127.0.0.1\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
\r\n";
    stream.write_all(request.as_bytes()).expect("ws handshake");

    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("ws handshake response");
        response.push(byte[0]);
    }
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 101"),
        "ws handshake failed: {response}"
    );
    stream
}

fn read_ws_binary_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).expect("ws frame header");
    let opcode = header[0] & 0x0f;
    let masked = (header[1] & 0x80) != 0;
    let len_code = header[1] & 0x7f;
    let len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut buf = [0u8; 2];
            stream.read_exact(&mut buf).expect("ws frame len16");
            u16::from_be_bytes(buf) as usize
        }
        127 => {
            let mut buf = [0u8; 8];
            stream.read_exact(&mut buf).expect("ws frame len64");
            u64::from_be_bytes(buf) as usize
        }
        _ => unreachable!(),
    };
    let mask = if masked {
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).expect("ws frame mask");
        Some(buf)
    } else {
        None
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("ws frame payload");
    if let Some(mask) = mask {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    assert_eq!(opcode, 0x2, "expected binary websocket frame");
    payload
}

fn send_ws_close(stream: &mut TcpStream) {
    let _ = stream.write_all(&[0x88, 0x80, 0, 0, 0, 0]);
}

#[test]
fn pds_endpoints_full_cycle() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}");

    let server_did = Did::new("did:web:localhost").expect("did");
    let jwt_secret = [42u8; 32];
    let app = PdsBuilder::new(server_did)
        .jwt_secret(jwt_secret)
        .pds_endpoint(&endpoint)
        .enable_firehose()
        .build_test_fixture();

    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve");
    });

    let client = TestClient::new();
    wait_ready(&client, &endpoint);

    let body = build_request_body(&JsonValue::Obj(vec![
        ("handle".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send createAccount");
    let v = assert_ok(resp, "createAccount");
    let did = json_string(&v, "did");

    let body = build_request_body(&JsonValue::Obj(vec![
        ("identifier".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.createSession"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send createSession");
    let v = assert_ok(resp, "createSession");
    let access_jwt = json_string(&v, "accessJwt");
    let refresh_jwt = json_string(&v, "refreshJwt");
    let bearer = format!("Bearer {access_jwt}");

    let wrong_scope = client
        .get(format!("{endpoint}/xrpc/com.atproto.server.getSession"))
        .header("authorization", format!("Bearer {refresh_jwt}"))
        .send()
        .expect("send access route with refresh token");
    assert!(wrong_scope.status().is_client_error());
    let wrong_scope = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.refreshSession"))
        .header("authorization", &bearer)
        .send()
        .expect("send refresh route with access token");
    assert!(wrong_scope.status().is_client_error());
    let missing_token = client
        .post(format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
        .header("content-type", "application/json")
        .body(b"{}".to_vec())
        .send()
        .expect("send protected route without token");
    assert!(missing_token.status().is_client_error());

    let resp = client
        .get(format!("{endpoint}/xrpc/com.atproto.server.describeServer"))
        .send()
        .expect("send describeServer");
    assert_ok(resp, "describeServer");

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.identity.resolveHandle?handle=alice.test"
        ))
        .send()
        .expect("send resolveHandle");
    assert_ok(resp, "resolveHandle");

    let resp = client
        .get(format!("{endpoint}/xrpc/com.atproto.server.getSession"))
        .header("authorization", &bearer)
        .send()
        .expect("send getSession");
    assert_ok(resp, "getSession");

    let body = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("post1".into())),
        (
            "record".into(),
            JsonValue::Obj(vec![
                ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                ("text".into(), JsonValue::Str("hello".into())),
                (
                    "createdAt".into(),
                    JsonValue::Str("2026-04-26T00:00:00Z".into()),
                ),
            ]),
        ),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
        .header("authorization", &bearer)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send createRecord");
    assert_ok(resp, "createRecord");

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=post1"
        ))
        .send()
        .expect("send getRecord");
    assert_ok(resp, "getRecord");

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.repo.listRecords?repo={did}&collection=app.bsky.feed.post"
        ))
        .send()
        .expect("send listRecords");
    assert_ok(resp, "listRecords");

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.repo.describeRepo?repo={did}"
        ))
        .send()
        .expect("send describeRepo");
    let v = assert_ok(resp, "describeRepo");
    assert_eq!(
        v.get("did").and_then(|value| value.as_str()),
        Some(did.as_str()),
        "describeRepo: did not match"
    );

    let body = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("post1".into())),
        (
            "record".into(),
            JsonValue::Obj(vec![
                ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                ("text".into(), JsonValue::Str("hello v2".into())),
                (
                    "createdAt".into(),
                    JsonValue::Str("2026-04-26T01:00:00Z".into()),
                ),
            ]),
        ),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.repo.putRecord"))
        .header("authorization", &bearer)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send putRecord");
    assert_ok(resp, "putRecord");

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.sync.getRepo?did={did}"
        ))
        .send()
        .expect("send getRepo");
    let status = resp.status();
    assert!(status.is_success(), "getRepo: status={status}");

    let blob_bytes: Vec<u8> = vec![0u8; 16];
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.repo.uploadBlob"))
        .header("authorization", &bearer)
        .header("content-type", "application/octet-stream")
        .body(blob_bytes)
        .send()
        .expect("send uploadBlob");
    let v = assert_ok(resp, "uploadBlob");
    let blob_cid =
        extract_blob_cid(&v).unwrap_or_else(|| panic!("uploadBlob: blob CID not found in {v:?}"));

    let resp = client
        .get(format!(
            "{endpoint}/xrpc/com.atproto.sync.getBlob?did={did}&cid={blob_cid}"
        ))
        .send()
        .expect("send getBlob");
    let status = resp.status();
    assert!(status.is_success(), "getBlob: status={status}");

    let resp = client
        .get(format!("{endpoint}/xrpc/app.bsky.feed.getTimeline"))
        .header("authorization", &bearer)
        .send()
        .expect("send getTimeline");
    assert_ok(resp, "getTimeline");

    let body = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("post1".into())),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.repo.deleteRecord"))
        .header("authorization", &bearer)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send deleteRecord");
    assert_ok(resp, "deleteRecord");

    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.refreshSession"))
        .header("authorization", format!("Bearer {refresh_jwt}"))
        .send()
        .expect("send refreshSession");
    let v = assert_ok(resp, "refreshSession");
    let new_refresh = json_string(&v, "refreshJwt");

    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.deleteSession"))
        .header("authorization", format!("Bearer {new_refresh}"))
        .send()
        .expect("send deleteSession");
    let status = resp.status();
    assert!(status.is_success(), "deleteSession: status={status}");
}

/// 異常系: 誤 password、bearer なし、不正 jwt、handle 重複登録の
/// 4xx 応答を検証する。
#[test]
fn auth_and_validation_failures() {
    let (endpoint, _) = spawn_pds();
    let client = TestClient::new();
    wait_ready(&client, &endpoint);

    let body = build_request_body(&JsonValue::Obj(vec![
        ("handle".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .expect("send createAccount #1"),
        "createAccount #1",
    );

    let body = build_request_body(&JsonValue::Obj(vec![
        ("identifier".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("wrong".into())),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.createSession"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send createSession wrong");
    assert!(
        resp.status().is_client_error(),
        "createSession wrong: status={}",
        resp.status()
    );

    let resp = client
        .get(format!("{endpoint}/xrpc/com.atproto.server.getSession"))
        .send()
        .expect("send getSession noauth");
    assert!(
        resp.status().is_client_error(),
        "getSession noauth: status={}",
        resp.status()
    );

    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.refreshSession"))
        .header("authorization", "Bearer not-a-real-jwt")
        .send()
        .expect("send refreshSession bad");
    assert!(
        resp.status().is_client_error(),
        "refreshSession bad: status={}",
        resp.status()
    );

    let body = build_request_body(&JsonValue::Obj(vec![
        ("handle".into(), JsonValue::Str("alice.test".into())),
        ("password".into(), JsonValue::Str("secret".into())),
    ]));
    let resp = client
        .post(format!("{endpoint}/xrpc/com.atproto.server.createAccount"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .expect("send createAccount dup");
    assert!(
        resp.status().is_client_error(),
        "createAccount duplicate: status={}",
        resp.status()
    );
}

/// createRecord 直後に commit frame が WebSocket に流れることを検証する。
#[test]
fn firehose_emits_commit_after_create_record() {
    let (endpoint, port) = spawn_pds();
    let client = TestClient::new();
    wait_ready(&client, &endpoint);

    let (did, access_jwt) = create_account_and_session(&client, &endpoint);
    let bearer = format!("Bearer {access_jwt}");

    let mut ws = connect_subscribe_repos(port);

    let body = build_request_body(&JsonValue::Obj(vec![
        ("repo".into(), JsonValue::Str(did.clone())),
        (
            "collection".into(),
            JsonValue::Str("app.bsky.feed.post".into()),
        ),
        ("rkey".into(), JsonValue::Str("fire1".into())),
        (
            "record".into(),
            JsonValue::Obj(vec![
                ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                ("text".into(), JsonValue::Str("hello firehose".into())),
                (
                    "createdAt".into(),
                    JsonValue::Str("2026-04-26T12:00:00Z".into()),
                ),
            ]),
        ),
    ]));
    assert_ok(
        client
            .post(format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
            .header("authorization", &bearer)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .expect("send createRecord"),
        "createRecord",
    );

    let frame = read_ws_binary_frame(&mut ws);
    assert!(!frame.is_empty(), "firehose frame is empty");
    send_ws_close(&mut ws);
}

#[test]
fn builder_custom_get_route_is_served() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let server_did = Did::new("did:web:localhost").expect("did");
    let jwt_secret = [42u8; 32];
    let app = PdsBuilder::new(server_did)
        .jwt_secret(jwt_secret)
        .pds_endpoint(&endpoint)
        .add_get_route("/status", |_req| async move {
            (
                [(
                    neco_atproto_server_core::http_host::http::header::CONTENT_TYPE,
                    "text/plain",
                )],
                "ok",
            )
                .into_response()
        })
        .build_test_fixture();

    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve");
    });

    let client = TestClient::new();
    wait_ready(&client, &endpoint);
    let resp = client
        .get(format!("{endpoint}/status"))
        .send()
        .expect("send status");
    let status = resp.status();
    let body = resp.text().expect("status body");
    assert!(status.is_success(), "status route: status={status}");
    assert_eq!(body, "ok");
}

#[test]
fn well_known_route_resolves_the_host_handle() {
    let (endpoint, _) = spawn_pds();
    let client = TestClient::new();
    wait_ready(&client, &endpoint);
    let (did, _) = create_account_and_session(&client, &endpoint);
    let response = client
        .get(format!("{endpoint}/.well-known/atproto-did"))
        .header("host", "alice.test")
        .send()
        .expect("send well-known request");
    let status = response.status();
    let body = response.text().expect("well-known body");
    assert!(status.is_success(), "well-known route: status={status}");
    assert_eq!(body, did);
}
