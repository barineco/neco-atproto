#![cfg_attr(not(feature = "test-fixtures"), allow(dead_code))]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const HTTP_PREFIX: &str = concat!("http:", "/", "/");
const HTTPS_PREFIX: &str = concat!("https:", "/", "/");
const READY_DEADLINE: Duration = Duration::from_secs(60);
const READY_LINE: &str = "PDS listening on";

#[cfg(feature = "test-fixtures")]
use neco_atproto_core::Did;
#[cfg(feature = "test-fixtures")]
use neco_atproto_pds::signing::{FileRepositoryKeyPort, RepositoryKeyPort};
#[cfg(feature = "test-fixtures")]
use neco_sha2::Sha256;

#[derive(Debug)]
struct ExpectedAccountAuthority {
    did: String,
    repository_did_key: String,
    preparation_identity: String,
    key_identity: String,
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn preparation_identity_from_disk(data: &std::path::Path) -> String {
    let prepared = data.join("repository-keys/prepared");
    let entries = std::fs::read_dir(prepared)
        .expect("prepared key directory")
        .map(|entry| entry.expect("prepared key entry"))
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "one prepared key must survive the crash");
    entries[0]
        .path()
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .expect("preparation Identity")
        .to_owned()
}

#[cfg(feature = "test-fixtures")]
fn expected_authority_after_crash(
    data: &std::path::Path,
    crash_point: &str,
) -> ExpectedAccountAuthority {
    let store = neco_atproto_pds::persistent_state::PersistentStateStore::open(data)
        .expect("crashed PDS state");
    let pending = store
        .all_pending_plc_geneses()
        .expect("pending PLC genesis");
    let (did, repository_did_key, preparation_identity) = if let Some(intent) = pending.first() {
        assert_eq!(pending.len(), 1, "one pending PLC genesis");
        (
            intent.did.clone(),
            intent.repository_did_key.clone(),
            intent.preparation_identity.clone(),
        )
    } else {
        assert_eq!(crash_point, "AccountPublishedBeforeResponse");
        let accounts = store.all_accounts().expect("published accounts");
        assert_eq!(accounts.len(), 1, "one account must be published");
        let did = accounts[0].0.clone();
        let receipt_bytes = store
            .get_did_document_receipt(&did)
            .expect("receipt lookup")
            .expect("published receipt");
        let receipt: serde_json::Value =
            serde_json::from_slice(&receipt_bytes).expect("published receipt JSON");
        (
            did,
            receipt["didKey"]
                .as_str()
                .expect("published repository did:key")
                .to_owned(),
            preparation_identity_from_disk(data),
        )
    };
    let prepared_path = data
        .join("repository-keys/prepared")
        .join(format!("{preparation_identity}.k256"));
    assert!(
        prepared_path.is_file(),
        "prepared key must survive {crash_point}"
    );
    let key_identity = hex_lower(&Sha256::digest(repository_did_key.as_bytes()).expect("SHA-256"));
    let key_port = FileRepositoryKeyPort::open(data.join("repository-keys"))
        .expect("crashed repository key port");
    let bound = key_port.public_key(&Did::new(did.clone()).expect("expected DID"));
    if matches!(
        crash_point,
        "BindBeforeStage" | "KeyBoundStored" | "AccountPublishedBeforeResponse"
    ) {
        let public = bound.expect("bound repository key after crash");
        assert_eq!(public.did_key(), repository_did_key);
        assert_eq!(public.identity().expect("key identity"), key_identity);
    } else {
        assert!(
            bound.is_err(),
            "repository key must remain prepared at {crash_point}"
        );
    }
    ExpectedAccountAuthority {
        did,
        repository_did_key,
        preparation_identity,
        key_identity,
    }
}

fn read_request(mut stream: &TcpStream) -> (String, Vec<u8>) {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        let count = stream.read(&mut buffer).expect("request read");
        assert!(count > 0, "request ended before headers");
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(position) = bytes.windows(4).position(|value| value == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let header = std::str::from_utf8(&bytes[..header_end])
        .expect("request header")
        .to_owned();
    let length = header
        .lines()
        .find_map(|line| {
            line.strip_prefix("Content-Length: ")
                .or_else(|| line.strip_prefix("content-length: "))
        })
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while bytes.len() < header_end + length {
        let count = stream.read(&mut buffer).expect("request body read");
        assert!(count > 0, "request body ended early");
        bytes.extend_from_slice(&buffer[..count]);
    }
    (header, bytes[header_end..header_end + length].to_vec())
}

fn respond(mut stream: TcpStream, status: &str, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("response header");
    stream.write_all(body).expect("response body");
}

fn spawn_plc_services() -> (String, String) {
    let (submit_url, resolver_url, _) = spawn_plc_services_with_count();
    (submit_url, resolver_url)
}

fn spawn_plc_services_with_count() -> (String, String, Arc<std::sync::atomic::AtomicUsize>) {
    let documents = Arc::new(Mutex::new(
        std::collections::BTreeMap::<String, Vec<u8>>::new(),
    ));
    let submit_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let submit = TcpListener::bind("127.0.0.1:0").expect("submit listener");
    let submit_url = format!(
        "{HTTP_PREFIX}{}",
        submit.local_addr().expect("submit address")
    );
    let submitted_documents = documents.clone();
    let submitted_counter = Arc::clone(&submit_count);
    thread::spawn(move || {
        for stream in submit.incoming() {
            let stream = stream.expect("submit connection");
            let (header, body) = read_request(&stream);
            let request_line = header.lines().next().unwrap_or_default();
            let path = request_line.split_whitespace().nth(1).expect("submit path");
            if request_line.starts_with("GET ") && path.ends_with("/log/audit") {
                respond(stream, "404 Not Found", b"{}");
                continue;
            }
            submitted_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let did = path.trim_start_matches('/').to_owned();
            let operation: serde_json::Value = serde_json::from_slice(&body).expect("operation");
            let repository_key = operation["verificationMethods"]["atproto"]
                .as_str()
                .expect("repository key")
                .trim_start_matches("did:key:");
            let handle = operation["alsoKnownAs"][0].as_str().expect("also known as");
            let endpoint = operation["services"]["atproto_pds"]["endpoint"]
                .as_str()
                .expect("PDS endpoint");
            let document = serde_json::json!({
                "@context": [
                    format!("{HTTPS_PREFIX}www.w3.org/ns/did/v1"),
                    format!("{HTTPS_PREFIX}w3id.org/security/multikey/v1"),
                ],
                "id": did,
                "alsoKnownAs": [handle],
                "verificationMethod": [{"id": format!("{did}#atproto"), "type": "Multikey", "controller": did, "publicKeyMultibase": repository_key}],
                "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": endpoint}]
            });
            submitted_documents
                .lock()
                .expect("documents")
                .insert(did, serde_json::to_vec(&document).expect("document"));
            respond(stream, "200 OK", b"{}");
        }
    });

    let resolver = TcpListener::bind("127.0.0.1:0").expect("resolver listener");
    let resolver_url = format!(
        "{HTTP_PREFIX}{}",
        resolver.local_addr().expect("resolver address")
    );
    thread::spawn(move || {
        for stream in resolver.incoming() {
            let stream = stream.expect("resolver connection");
            let (header, _) = read_request(&stream);
            let path = header.lines().next().expect("resolver request");
            let did = path
                .split_whitespace()
                .nth(1)
                .expect("resolver DID")
                .trim_start_matches('/')
                .replace("%3A", ":");
            let body = documents.lock().expect("documents").get(&did).cloned();
            match body {
                Some(body) => respond(stream, "200 OK", &body),
                None => respond(stream, "404 Not Found", b"{}"),
            }
        }
    });
    (submit_url, resolver_url, submit_count)
}

fn try_request_with_authorization(
    port: u16,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", body.len()).expect("request");
    if let Some(value) = authorization {
        write!(stream, "Authorization: {value}\r\n").expect("authorization");
    }
    stream.write_all(b"\r\n").expect("request separator");
    stream.write_all(body.as_bytes()).expect("request body");
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let split = response
        .windows(4)
        .position(|value| value == b"\r\n\r\n")
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "response headers")
        })?;
    let header = std::str::from_utf8(&response[..split])
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "response status"))?;
    Ok((status, response[split + 4..].to_vec()))
}

fn try_request(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, Vec<u8>)> {
    let auth_header = bearer.map(|token| format!("Bearer {token}"));
    try_request_with_authorization(port, method, path, auth_header.as_deref(), body)
}

fn request_with_authorization(
    port: u16,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &str,
) -> (u16, Vec<u8>) {
    try_request_with_authorization(port, method, path, authorization, body).expect("PDS response")
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        encoded.push(TABLE[(triple >> 18) & 0x3f] as char);
        encoded.push(TABLE[(triple >> 12) & 0x3f] as char);
        encoded.push(if chunk.len() > 1 {
            TABLE[(triple >> 6) & 0x3f] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            TABLE[triple & 0x3f] as char
        } else {
            '='
        });
    }
    encoded
}

fn basic_auth_header(username: &str, password: &str) -> String {
    let raw = format!("{username}:{password}");
    format!("Basic {}", encode_base64(raw.as_bytes()))
}

fn request(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> (u16, Vec<u8>) {
    try_request(port, method, path, bearer, body).expect("PDS response")
}

struct PdsProcess {
    child: Child,
    ready_lines: Receiver<String>,
    stderr_log: Arc<Mutex<String>>,
}

impl PdsProcess {
    fn kill(&mut self) -> std::io::Result<()> {
        self.child.kill()
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait()
    }

    fn stderr_text(&self) -> String {
        self.stderr_log.lock().expect("PDS stderr log").clone()
    }
}

impl Drop for PdsProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_pds_with_env(
    port: u16,
    data: &std::path::Path,
    submit: &str,
    resolver: &str,
    extra_env: &[(&str, &str)],
) -> PdsProcess {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pds"));
    command
        .env("PDS_PORT", port.to_string())
        .env("PDS_SERVER_DID", "did:web:localhost")
        .env("PDS_JWT_SECRET", "42".repeat(32))
        .env("PDS_ENDPOINT", format!("{HTTP_PREFIX}127.0.0.1:{port}"))
        .env("PDS_DATA_DIR", data)
        .env("PDS_PLC_SIGNING_KEY", "43".repeat(32))
        .env("PDS_PLC_DIRECTORY_ENDPOINT", submit)
        .env("PDS_IDENTITY_RESOLVER_ENDPOINT", resolver)
        .env("PDS_DID_PLC_URL", resolver)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (key, value) in extra_env {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("spawn PDS");
    let stderr = child.stderr.take().expect("PDS stderr pipe");
    let stderr_log = Arc::new(Mutex::new(String::new()));
    let (sender, ready_lines) = mpsc::channel();
    let log = stderr_log.clone();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let mut log = log.lock().expect("PDS stderr log");
            log.push_str(&line);
            log.push('\n');
            drop(log);
            let _ = sender.send(line);
        }
    });
    PdsProcess {
        child,
        ready_lines,
        stderr_log,
    }
}

fn spawn_pds(
    port: u16,
    data: &std::path::Path,
    submit: &str,
    resolver: &str,
    crash_point: Option<&str>,
) -> PdsProcess {
    match crash_point {
        Some(point) => spawn_pds_with_env(
            port,
            data,
            submit,
            resolver,
            &[("PDS_ACCOUNT_CRASH_POINT", point)],
        ),
        None => spawn_pds_with_env(port, data, submit, resolver, &[]),
    }
}

fn wait_ready(pds: &mut PdsProcess, port: u16) {
    let deadline = Instant::now() + READY_DEADLINE;
    loop {
        if let Some(status) = pds.child.try_wait().expect("PDS status") {
            panic!(
                "PDS exited before ready: {status}\nstderr:\n{}",
                pds.stderr_text()
            );
        }
        assert!(
            Instant::now() < deadline,
            "PDS did not report ready within {READY_DEADLINE:?}\nstderr:\n{}",
            pds.stderr_text()
        );
        match pds.ready_lines.recv_timeout(Duration::from_millis(50)) {
            Ok(line) if line.contains(READY_LINE) => break,
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                let status = pds.child.wait().expect("PDS status");
                panic!(
                    "PDS closed stderr before ready: {status}\nstderr:\n{}",
                    pds.stderr_text()
                );
            }
        }
    }
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        if let Some(status) = pds.child.try_wait().expect("PDS status") {
            panic!(
                "PDS exited after ready line: {status}\nstderr:\n{}",
                pds.stderr_text()
            );
        }
        assert!(
            Instant::now() < deadline,
            "PDS did not accept connections within {READY_DEADLINE:?}\nstderr:\n{}",
            pds.stderr_text()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn connect_subscribe_repos(port: u16, cursor: u64) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("websocket connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("websocket read timeout");
    write!(
        stream,
        "GET /xrpc/com.atproto.sync.subscribeRepos?cursor={cursor} HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )
    .expect("websocket handshake");
    let mut response = Vec::new();
    let mut byte = [0_u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream
            .read_exact(&mut byte)
            .expect("websocket handshake response");
        response.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 101"),
        "websocket upgrade"
    );
    stream
}

fn read_ws_binary_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0_u8; 2];
    stream.read_exact(&mut header).expect("websocket header");
    assert_eq!(header[0] & 0x0f, 0x2, "binary websocket frame");
    let length = match header[1] & 0x7f {
        value @ 0..=125 => usize::from(value),
        126 => {
            let mut bytes = [0_u8; 2];
            stream.read_exact(&mut bytes).expect("websocket length");
            usize::from(u16::from_be_bytes(bytes))
        }
        127 => {
            let mut bytes = [0_u8; 8];
            stream.read_exact(&mut bytes).expect("websocket length");
            usize::try_from(u64::from_be_bytes(bytes)).expect("websocket frame length")
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0_u8; length];
    stream.read_exact(&mut payload).expect("websocket payload");
    payload
}

#[cfg(feature = "test-fixtures")]
fn persistent_events(
    data: &std::path::Path,
) -> Vec<neco_atproto_pds::persistent_state::DurableEvent> {
    let snapshot = tempfile::tempdir().expect("snapshot dir");
    std::fs::copy(
        data.join("pds-meta.redb"),
        snapshot.path().join("pds-meta.redb"),
    )
    .expect("copy redb snapshot");
    drop(
        neco_atproto_pds::store_adapter::PdsStoreAdapter::open(snapshot.path()).expect("PDS store"),
    );
    neco_atproto_pds::persistent_state::PersistentStateStore::open(snapshot.path())
        .expect("PDS persistent store")
        .all_events()
        .expect("read PDS events")
}

#[test]
fn docker_binary_uses_separate_http_submit_and_resolver_across_restart() {
    let data = tempfile::tempdir().expect("PDS data");
    let (submit, resolver) = spawn_plc_services();
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("port probe")
        .local_addr()
        .expect("port")
        .port();
    let mut pds = spawn_pds(port, data.path(), &submit, &resolver, None);
    wait_ready(&mut pds, port);
    let account = request(
        port,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    if account.0 != 200 {
        pds.kill().expect("stop failed PDS");
        pds.wait().expect("wait failed PDS");
    }
    assert_eq!(account.0, 200, "{}", String::from_utf8_lossy(&account.1));
    let account: serde_json::Value = serde_json::from_slice(&account.1).expect("account JSON");
    let did = account["did"].as_str().expect("DID");
    let access = account["accessJwt"].as_str().expect("access token");
    let record = request(
        port,
        "POST",
        "/xrpc/com.atproto.repo.createRecord",
        Some(access),
        &format!(
            r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"first","record":{{"$type":"app.bsky.feed.post","text":"docker","createdAt":"2026-10-15T00:00:00Z"}}}}"#
        ),
    );
    pds.kill().expect("stop PDS");
    pds.wait().expect("wait PDS");
    assert_eq!(record.0, 200, "{}", String::from_utf8_lossy(&record.1));
    let mut restarted = spawn_pds(port, data.path(), &submit, &resolver, None);
    wait_ready(&mut restarted, port);
    assert_eq!(request(port, "GET", &format!("/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=first"), None, "").0, 200);
    restarted.kill().expect("stop restarted PDS");
    restarted.wait().expect("wait restarted PDS");
}

#[test]
#[cfg(feature = "test-fixtures")]
fn durable_firehose_resumes_exactly_once_across_process_restart() {
    let data = tempfile::tempdir().expect("PDS data");
    let (submit, resolver) = spawn_plc_services();
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("port probe")
        .local_addr()
        .expect("port")
        .port();
    let mut pds = spawn_pds(port, data.path(), &submit, &resolver, None);
    wait_ready(&mut pds, port);
    let account = request(
        port,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"firehose.test","password":"correct horse battery staple"}"#,
    );
    if account.0 != 200 {
        pds.kill().expect("stop failed PDS");
        pds.wait().expect("wait failed PDS");
    }
    assert_eq!(account.0, 200, "{}", String::from_utf8_lossy(&account.1));
    let account: serde_json::Value = serde_json::from_slice(&account.1).expect("account");
    let did = account["did"].as_str().expect("DID");
    let access = account["accessJwt"].as_str().expect("access");
    let initial = persistent_events(data.path());
    let generation = initial
        .last()
        .expect("initial event")
        .generation_identity()
        .to_owned();
    let baseline = initial.last().map_or(0, |event| event.cursor());
    let mut live = connect_subscribe_repos(port, baseline);
    assert_eq!(
        request(
            port,
            "POST",
            "/xrpc/com.atproto.repo.createRecord",
            Some(access),
            &format!(
                r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"first","record":{{"$type":"app.bsky.feed.post","text":"first","createdAt":"2026-10-15T00:00:00Z"}}}}"#
            ),
        )
        .0,
        200
    );
    assert!(!read_ws_binary_frame(&mut live).is_empty());
    let after_first = persistent_events(data.path());
    let first_event = after_first.last().expect("first event");
    let first_cursor = first_event.cursor();
    assert!(
        !first_event
            .repository_ops()
            .expect("durable operations")
            .is_empty(),
        "durable commit operations"
    );
    pds.kill().expect("stop PDS");
    pds.wait().expect("wait PDS");

    let mut restarted = spawn_pds(port, data.path(), &submit, &resolver, None);
    wait_ready(&mut restarted, port);
    assert_eq!(
        persistent_events(data.path())
            .last()
            .expect("restarted event")
            .generation_identity(),
        generation
    );
    let mut resumed = connect_subscribe_repos(port, first_cursor);
    assert_eq!(
        request(
            port,
            "POST",
            "/xrpc/com.atproto.repo.createRecord",
            Some(access),
            &format!(
                r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"second","record":{{"$type":"app.bsky.feed.post","text":"second","createdAt":"2026-10-15T00:00:00Z"}}}}"#
            ),
        )
        .0,
        200
    );
    assert!(!read_ws_binary_frame(&mut resumed).is_empty());
    let after_second = persistent_events(data.path());
    let replay_count = after_second
        .iter()
        .filter(|event| event.cursor() > baseline)
        .count();
    assert_eq!(replay_count, 2, "two durable events after baseline");
    let mut replay = connect_subscribe_repos(port, baseline);
    for _ in 0..replay_count {
        assert!(!read_ws_binary_frame(&mut replay).is_empty());
    }
    replay
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("replay timeout");
    let mut unexpected = [0_u8; 2];
    assert!(
        replay.read_exact(&mut unexpected).is_err(),
        "unexpected third replay frame"
    );
    restarted.kill().expect("stop restarted PDS");
    restarted.wait().expect("wait restarted PDS");
}

#[test]
#[cfg(feature = "test-fixtures")]
fn account_creation_crash_matrix_converges_across_process_restart() {
    let (submit, resolver) = spawn_plc_services();
    for crash_point in [
        "PreparedStored",
        "SubmitPublishedBeforeStage",
        "SubmittedStored",
        "ObservationBeforeStage",
        "ObservedStored",
        "BindBeforeStage",
        "KeyBoundStored",
        "AccountPublishedBeforeResponse",
    ] {
        let data = tempfile::tempdir().expect("PDS data");
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("port probe")
            .local_addr()
            .expect("port")
            .port();
        let mut crashed = spawn_pds(port, data.path(), &submit, &resolver, Some(crash_point));
        wait_ready(&mut crashed, port);
        let response = try_request(
            port,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
        );
        assert!(
            response.is_err(),
            "{crash_point} must end the HTTP response"
        );
        let status = crashed.wait().expect("wait crashed PDS");
        assert!(
            !status.success(),
            "{crash_point} must abort the PDS process"
        );
        let expected = expected_authority_after_crash(data.path(), crash_point);

        let mut restarted = spawn_pds(port, data.path(), &submit, &resolver, None);
        wait_ready(&mut restarted, port);
        let retry = request(
            port,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
        );
        let account = if retry.0 == 200 {
            serde_json::from_slice::<serde_json::Value>(&retry.1).expect("retried account JSON")
        } else {
            let session = request(
                port,
                "POST",
                "/xrpc/com.atproto.server.createSession",
                None,
                r#"{"identifier":"alice.test","password":"correct horse battery staple"}"#,
            );
            assert_eq!(
                session.0, 200,
                "{crash_point} must publish one usable account"
            );
            serde_json::from_slice::<serde_json::Value>(&session.1).expect("session JSON")
        };
        let did = account["did"].as_str().expect("DID");
        let access = account["accessJwt"].as_str().expect("access token");
        assert_eq!(
            did, expected.did,
            "{crash_point} must reuse the pending DID"
        );
        assert_eq!(
            request(
                port,
                "POST",
                "/xrpc/com.atproto.repo.createRecord",
                Some(access),
                &format!(
                    r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"after-crash","record":{{"$type":"app.bsky.feed.post","text":"{crash_point}","createdAt":"2026-10-15T00:00:00Z"}}}}"#
                ),
            )
            .0,
            200,
            "{crash_point} must retain the bound repository key"
        );
        restarted.kill().expect("stop restarted PDS");
        restarted.wait().expect("wait restarted PDS");
        let store = neco_atproto_pds::persistent_state::PersistentStateStore::open(data.path())
            .expect("PDS state");
        let accounts = store.all_accounts().expect("accounts");
        assert_eq!(accounts.len(), 1);
        assert!(store
            .all_pending_plc_geneses()
            .expect("pending PLC genesis")
            .is_empty());
        assert!(store
            .get_account(&expected.did)
            .expect("account lookup")
            .is_some());
        assert_eq!(
            store
                .get_signing_key_reference(&expected.did)
                .expect("signing key lookup")
                .expect("signing key reference"),
            expected.key_identity
        );
        let receipt_bytes = store
            .get_did_document_receipt(&expected.did)
            .expect("receipt lookup")
            .expect("receipt");
        let receipt: serde_json::Value =
            serde_json::from_slice(&receipt_bytes).expect("receipt JSON");
        assert_eq!(receipt["did"], expected.did);
        assert_eq!(receipt["didKey"], expected.repository_did_key);
        assert_eq!(receipt["keyIdentity"], expected.key_identity);
        drop(store);
        let key_port = FileRepositoryKeyPort::open(data.path().join("repository-keys"))
            .expect("converged repository key port");
        let public = key_port
            .public_key(&Did::new(expected.did.clone()).expect("converged DID"))
            .expect("converged repository key");
        assert_eq!(public.did_key(), expected.repository_did_key);
        assert_eq!(
            public.identity().expect("converged key identity"),
            expected.key_identity
        );
        let prepared_path = data
            .path()
            .join("repository-keys/prepared")
            .join(format!("{}.k256", expected.preparation_identity));
        if crash_point != "AccountPublishedBeforeResponse" {
            assert!(
                !prepared_path.exists(),
                "{crash_point} must discard the exact prepared key after convergence"
            );
        } else {
            assert!(
                prepared_path.is_file(),
                "published account crash must retain the exact prepared hard link"
            );
        }

        let mut verified = spawn_pds(port, data.path(), &submit, &resolver, None);
        wait_ready(&mut verified, port);
        assert_eq!(
            request(
                port,
                "GET",
                &format!(
                    "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=after-crash"
                ),
                None,
                "",
            )
            .0,
            200,
            "{crash_point} must preserve the repository across another restart"
        );
        verified.kill().expect("stop verified PDS");
        verified.wait().expect("wait verified PDS");
    }
}

#[test]
#[cfg(feature = "test-fixtures")]
fn crash_points_resume_one_event() {
    for crash_point in ["before_commit", "after_commit"] {
        let (submit, resolver, submit_count) = spawn_plc_services_with_count();
        let data = tempfile::tempdir().expect("PDS data");
        let port = TcpListener::bind("127.0.0.1:0")
            .expect("port probe")
            .local_addr()
            .expect("port")
            .port();
        let mut crashed = spawn_pds(port, data.path(), &submit, &resolver, Some(crash_point));
        wait_ready(&mut crashed, port);
        let response = try_request(
            port,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
        );
        assert!(
            response.is_err(),
            "{crash_point} must abort the HTTP response"
        );
        let status = crashed.wait().expect("wait crashed PDS");
        assert!(
            !status.success(),
            "{crash_point} must abort the PDS process"
        );

        let store = neco_atproto_pds::store_adapter::PdsStoreAdapter::open(data.path())
            .expect("reopen after crash");
        let accounts_after_crash = store.all_accounts().expect("accounts");
        drop(store);
        let events_after_crash =
            neco_atproto_pds::persistent_state::PersistentStateStore::open(data.path())
                .expect("persistent")
                .all_events()
                .expect("events");
        if crash_point == "before_commit" {
            assert!(
                accounts_after_crash.is_empty(),
                "before_commit must leave account uncommitted"
            );
            assert!(
                events_after_crash.is_empty(),
                "before_commit must leave events uncommitted"
            );
        } else {
            assert_eq!(
                accounts_after_crash.len(),
                1,
                "after_commit must commit the account"
            );
            assert_eq!(
                events_after_crash
                    .iter()
                    .map(|event| event.kind())
                    .collect::<Vec<_>>(),
                vec!["#identity", "#account", "#commit", "#sync"],
                "after_commit must commit the creation events atomically"
            );
        }
        let mut restarted = spawn_pds(port, data.path(), &submit, &resolver, None);
        wait_ready(&mut restarted, port);
        let retry = request(
            port,
            "POST",
            "/xrpc/com.atproto.server.createAccount",
            None,
            r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
        );
        if crash_point == "before_commit" {
            assert_eq!(
                retry.0,
                200,
                "before_commit retry must succeed: {}",
                String::from_utf8_lossy(&retry.1)
            );
        } else {
            assert_eq!(
                retry.0,
                400,
                "after_commit retry must be refused: {}",
                String::from_utf8_lossy(&retry.1)
            );
        }
        restarted.kill().expect("stop restarted PDS");
        restarted.wait().expect("wait restarted PDS");

        let final_store = neco_atproto_pds::store_adapter::PdsStoreAdapter::open(data.path())
            .expect("reopen final store");
        assert_eq!(final_store.all_accounts().expect("final accounts").len(), 1);
        drop(final_store);
        assert_eq!(
            neco_atproto_pds::persistent_state::PersistentStateStore::open(data.path())
                .expect("final persistent")
                .all_events()
                .expect("final events")
                .len(),
            4
        );
        assert_eq!(
            submit_count.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "PLC genesis must be submitted once across {crash_point}"
        );
    }
}

#[test]
fn docker_binary_configures_describe_server_and_reports_english_errors() {
    let missing_env = Command::new(env!("CARGO_BIN_EXE_pds"))
        .env_clear()
        .output()
        .expect("run PDS without env");
    assert!(!missing_env.status.success());
    let stderr = String::from_utf8_lossy(&missing_env.stderr);
    assert!(
        stderr.contains("error: environment variable PDS_SERVER_DID is not set"),
        "expected English missing-env error, got: {stderr}"
    );

    let data = tempfile::tempdir().expect("PDS data");
    let (submit, resolver) = spawn_plc_services();
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("port probe")
        .local_addr()
        .expect("port")
        .port();
    let mut command = Command::new(env!("CARGO_BIN_EXE_pds"));
    command
        .env("PDS_PORT", port.to_string())
        .env("PDS_SERVER_DID", "did:web:pds.example.com")
        .env("PDS_JWT_SECRET", "42".repeat(32))
        .env("PDS_ENDPOINT", format!("{HTTP_PREFIX}127.0.0.1:{port}"))
        .env("PDS_DATA_DIR", data.path())
        .env("PDS_PLC_SIGNING_KEY", "43".repeat(32))
        .env("PDS_PLC_DIRECTORY_ENDPOINT", &submit)
        .env("PDS_IDENTITY_RESOLVER_ENDPOINT", &resolver)
        .env("PDS_DID_PLC_URL", &resolver)
        .env(
            "PDS_AVAILABLE_USER_DOMAINS",
            ".example.com, .alt.example.com",
        )
        .env("PDS_CONTACT_EMAIL", "ops@example.com")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn configured PDS");
    let stderr_pipe = child.stderr.take().expect("stderr pipe");
    let stderr_log = Arc::new(Mutex::new(String::new()));
    let (sender, ready_lines) = mpsc::channel();
    let log = stderr_log.clone();
    thread::spawn(move || {
        for line in BufReader::new(stderr_pipe).lines().map_while(Result::ok) {
            let mut log = log.lock().expect("stderr log");
            log.push_str(&line);
            log.push('\n');
            drop(log);
            let _ = sender.send(line);
        }
    });
    let mut pds = PdsProcess {
        child,
        ready_lines,
        stderr_log,
    };
    wait_ready(&mut pds, port);
    let (status, body) = request(
        port,
        "GET",
        "/xrpc/com.atproto.server.describeServer",
        None,
        "",
    );
    pds.kill().expect("stop PDS");
    pds.wait().expect("wait PDS");
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
    let described: serde_json::Value = serde_json::from_slice(&body).expect("describeServer JSON");
    assert_eq!(
        described["availableUserDomains"],
        serde_json::json!([".example.com", ".alt.example.com"])
    );
    assert_eq!(
        described["contact"],
        serde_json::json!({"email": "ops@example.com"})
    );
}

#[test]
fn docker_binary_applies_admin_and_invite_settings_from_environment() {
    let data = tempfile::tempdir().expect("PDS data");
    let (submit, resolver) = spawn_plc_services();
    let port = TcpListener::bind("127.0.0.1:0")
        .expect("port probe")
        .local_addr()
        .expect("port")
        .port();
    let raw_password = "  raw-admin-secret  ";
    let mut pds = spawn_pds_with_env(
        port,
        data.path(),
        &submit,
        &resolver,
        &[
            ("PDS_ADMIN_PASSWORD", raw_password),
            ("PDS_INVITE_CODE_REQUIRED", "1"),
        ],
    );
    wait_ready(&mut pds, port);

    let (desc_status, desc_body) = request(
        port,
        "GET",
        "/xrpc/com.atproto.server.describeServer",
        None,
        "",
    );
    assert_eq!(desc_status, 200, "{}", String::from_utf8_lossy(&desc_body));
    let described: serde_json::Value =
        serde_json::from_slice(&desc_body).expect("describeServer JSON");
    assert_eq!(described["inviteCodeRequired"], true);

    let valid_auth = basic_auth_header("admin", raw_password);
    let (stats_status, stats_body) = request_with_authorization(
        port,
        "GET",
        "/xrpc/neco.pds.admin.getServerStats",
        Some(&valid_auth),
        "",
    );
    assert_eq!(
        stats_status,
        200,
        "raw PDS_ADMIN_PASSWORD must authenticate getServerStats: {}",
        String::from_utf8_lossy(&stats_body)
    );
    let stats: serde_json::Value = serde_json::from_slice(&stats_body).expect("stats JSON");
    assert_eq!(stats["invites"]["required"], true);

    let trimmed_auth = basic_auth_header("admin", raw_password.trim());
    let (trimmed_status, _) = request_with_authorization(
        port,
        "GET",
        "/xrpc/neco.pds.admin.getServerStats",
        Some(&trimmed_auth),
        "",
    );
    assert_eq!(
        trimmed_status, 401,
        "trimmed password must be rejected when PDS_ADMIN_PASSWORD has surrounding whitespace"
    );

    let wrong_auth = basic_auth_header("admin", "wrong-password");
    let (wrong_status, _) = request_with_authorization(
        port,
        "GET",
        "/xrpc/neco.pds.admin.getServerStats",
        Some(&wrong_auth),
        "",
    );
    assert_eq!(wrong_status, 401);

    pds.kill().expect("stop PDS");
    pds.wait().expect("wait PDS");
}
