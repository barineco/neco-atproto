//! 事象の再送と実時間配信を購読経路で観測する検査。

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityTransport, ResolutionEnvironment, ResolutionObservation, ResolvingIdentity,
};
use neco_atproto_identity::types::{DidDocument, SourceKind};
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::plc_directory::PlcDirectoryPort;
use neco_atproto_pds::signing::{
    BoundRepositoryKey, PreparedRepositoryKey, RepositoryKeyPort, RepositoryPublicKey,
    RepositorySigningFailure,
};
use neco_atproto_pds::PdsBuilder;
use neco_atproto_sync::decode::SyncEvent;
use neco_atproto_sync::split_frame;

#[derive(Clone)]
struct ProductionKeyPort {
    secret: Arc<Mutex<neco_secp::SecretKey>>,
    bound: Arc<Mutex<BTreeSet<String>>>,
}

impl ProductionKeyPort {
    fn new() -> Self {
        Self {
            secret: Arc::new(Mutex::new(
                neco_secp::SecretKey::from_bytes([0x51; 32]).expect("repository key"),
            )),
            bound: Arc::new(Mutex::new(BTreeSet::new())),
        }
    }

    fn public(&self) -> RepositoryPublicKey {
        RepositoryPublicKey::new(
            neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
            &(self
                .secret
                .lock()
                .expect("key mutex")
                .public_key()
                .expect("public key")
                .to_sec1_bytes()),
        )
        .expect("validated repository public key")
    }
}

impl RepositoryKeyPort for ProductionKeyPort {
    fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        PreparedRepositoryKey::from_port("durable-firehose-prepared-v1", self.public())
    }

    fn bind_prepared_key(
        &self,
        prepared: &PreparedRepositoryKey,
        did: &Did,
    ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
        if prepared.public_key() != &self.public() {
            return Err(RepositorySigningFailure::KeyMismatch);
        }
        self.bound
            .lock()
            .expect("bound mutex")
            .insert(did.as_str().to_owned());
        Ok(BoundRepositoryKey {
            did: did.clone(),
            key_identity: self.public().identity().expect("key identity"),
            public_key: self.public(),
        })
    }

    fn discard_prepared_key(
        &self,
        _prepared: &PreparedRepositoryKey,
    ) -> Result<(), RepositorySigningFailure> {
        Ok(())
    }

    fn unbind_key(&self, did: &Did, _key_identity: &str) -> Result<(), RepositorySigningFailure> {
        self.bound.lock().expect("bound mutex").remove(did.as_str());
        Ok(())
    }

    fn public_key(&self, did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
        if !self
            .bound
            .lock()
            .expect("bound mutex")
            .contains(did.as_str())
        {
            return Err(RepositorySigningFailure::key_unavailable());
        }
        Ok(self.public())
    }

    fn sign(
        &self,
        did: &Did,
        unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], RepositorySigningFailure> {
        if unsigned_commit.did() != did {
            return Err(RepositorySigningFailure::repository_did_mismatch());
        }
        self.secret
            .lock()
            .expect("key mutex")
            .sign_ecdsa_prehash(unsigned_commit.prehash().expect("prehash"))
            .map(|signature| signature.to_bytes())
            .map_err(RepositorySigningFailure::invalid_signature_with_source)
    }
}

#[derive(Clone, Default)]
struct DirectorySubmissionPort {
    states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
    publication: Arc<Mutex<BTreeMap<String, DidDocument>>>,
}

impl PlcDirectoryPort for DirectorySubmissionPort {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        let mut states = self.states.lock().expect("directory states");
        let state = match states.get(did.as_str()) {
            Some(previous) => previous.apply(operation)?,
            None => VerifiedPlcState::from_genesis(operation)?,
        };
        states.insert(did.as_str().to_owned(), state.clone());
        if state.did() != did {
            return Err(IdentityFailure::new(
                IdentityFailureKind::Plc,
                "fixture_submit",
                "fixture-directory",
                did.as_str(),
                "genesis DID mismatch",
            ));
        }
        let document = state.document()?;
        self.publication
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/durable_firehose.rs",
                    "identity",
                    "Network",
                )
            })?
            .insert(did.as_str().to_owned(), document);
        Ok(operation.cid().as_str().to_owned())
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        self.states
            .lock()
            .expect("directory states")
            .get(did.as_str())
            .cloned()
            .ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::DidNotFound,
                    "read_plc_state",
                    "test directory",
                    did.as_str(),
                    "DID not found",
                )
            })
    }

    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
        Ok(self
            .states
            .lock()
            .expect("directory states")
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

#[derive(Clone)]
struct DirectoryObservationResolver {
    observed: Arc<Mutex<BTreeMap<String, DidDocument>>>,
}

impl IdentityTransport for DirectoryObservationResolver {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        let observed = self.observed.lock().map_err(|_| {
            IdentityFailure::new(
                IdentityFailureKind::Network,
                "resolve_handle",
                "fixture-directory",
                handle.as_str(),
                "directory mutex poisoned",
            )
        })?;
        let document = observed
            .values()
            .find(|document| document.claimed_handle() == Some(handle))
            .ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::HandleNotFound,
                    "resolve_handle",
                    "fixture-directory",
                    handle.as_str(),
                    "handle not found",
                )
            })?;
        Ok(ResolutionObservation::new(
            "resolve_handle",
            "fixture-directory",
            serde_json::json!({"did": document.id().as_str()})
                .to_string()
                .into_bytes(),
            SourceKind::Fixture,
        ))
    }
    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        fn observe_document(
            raw: &necoherence::exact_json::JsonValue,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            let encoded =
                necoherence::semantic_codegen_runtime::encode_json(raw).map_err(|_| {
                    IdentityFailure::new(
                        IdentityFailureKind::MalformedResponse,
                        "pds_identity",
                        "services/pds/tests/durable_firehose.rs",
                        "identity",
                        "MalformedResponse",
                    )
                })?;
            Ok(ResolutionObservation::new(
                "resolve_did",
                "fixture-directory",
                encoded.into_bytes(),
                SourceKind::Fixture,
            ))
        }

        let document = self
            .observed
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/durable_firehose.rs",
                    "identity",
                    "Network",
                )
            })?
            .get(did.as_str())
            .cloned()
            .ok_or(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "pds_identity",
                "services/pds/tests/durable_firehose.rs",
                "identity",
                "DidNotFound",
            ))?;
        observe_document(document.raw())
    }
}

fn spawn(
    directory: &Path,
) -> (
    String,
    u16,
    neco_atproto_pds::persistent_state::PersistentStateStore,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let plc_directory = DirectorySubmissionPort::default();
    let resolver = DirectoryObservationResolver {
        observed: plc_directory.publication.clone(),
    };
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([0x42; 32])
        .pds_endpoint(&endpoint)
        .plc_signer(Arc::new(
            PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
        ))
        .repository_key_port(Arc::new(ProductionKeyPort::new()))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            resolver,
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(plc_directory))
        .data_dir(directory)
        .enable_firehose()
        .build_file()
        .expect("production PDS");
    let durable = app.persistent_state().expect("durable state");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    (endpoint, port, durable)
}

fn post_json(endpoint: &str, nsid: &str, bearer: Option<&str>, body: &str) -> (u16, Vec<u8>) {
    let address = endpoint.strip_prefix("http://").expect("HTTP endpoint");
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("timeout");
    write!(
        stream,
        "POST /xrpc/{nsid} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    )
    .expect("request head");
    if let Some(token) = bearer {
        write!(stream, "Authorization: Bearer {token}\r\n").expect("authorization");
    }
    stream.write_all(b"\r\n").expect("head end");
    stream.write_all(body.as_bytes()).expect("request body");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("response");
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response header");
    let header = std::str::from_utf8(&response[..header_end]).expect("header UTF-8");
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .expect("status");
    (status, response[header_end + 4..].to_vec())
}

fn json_string(bytes: &[u8], name: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .expect("JSON")
        .get(name)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("{name} is absent"))
        .to_owned()
}

fn create_record(endpoint: &str, did: &str, access: &str, rkey: &str) {
    let (status, body) = post_json(
        endpoint,
        "com.atproto.repo.createRecord",
        Some(access),
        &format!(
            r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"{rkey}","record":{{"$type":"app.bsky.feed.post","text":"{rkey}","createdAt":"2026-07-17T00:00:00Z"}}}}"#
        ),
    );
    assert_eq!(
        status,
        200,
        "createRecord {rkey}: {}",
        String::from_utf8_lossy(&body)
    );
}

struct DurableState {
    last_cursor: u64,
}

fn read_durable_state(
    durable: &neco_atproto_pds::persistent_state::PersistentStateStore,
) -> DurableState {
    let last_cursor = durable.last_event_seq().expect("last seq");
    assert!(last_cursor > 0, "at least one durable event");
    DurableState { last_cursor }
}

fn connect_subscribe(port: u16, query: &str, read_timeout: Duration) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("ws connect");
    stream
        .set_read_timeout(Some(read_timeout))
        .expect("timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .expect("write timeout");
    let request = format!(
        "GET /xrpc/com.atproto.sync.subscribeRepos{query} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).expect("handshake");
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("handshake response");
        response.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 101"),
        "websocket handshake failed"
    );
    stream
}

fn try_read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut header = [0u8; 2];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(_) => return None,
    }
    let len_code = header[1] & 0x7f;
    let len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut buffer = [0u8; 2];
            stream.read_exact(&mut buffer).expect("frame len16");
            u16::from_be_bytes(buffer) as usize
        }
        127 => {
            let mut buffer = [0u8; 8];
            stream.read_exact(&mut buffer).expect("frame len64");
            u64::from_be_bytes(buffer) as usize
        }
        _ => unreachable!(),
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).expect("frame payload");
    Some(payload)
}

fn frame_cursor(payload: &[u8]) -> Option<u64> {
    SyncEvent::decode(split_frame(payload).ok()?)
        .ok()?
        .cursor()
        .map(|cursor| cursor.as_u64())
}

fn contains(payload: &[u8], needle: &[u8]) -> bool {
    payload.windows(needle.len()).any(|window| window == needle)
}

fn send_close(stream: &mut TcpStream) {
    let _ = stream.write_all(&[0x88, 0x80, 0, 0, 0, 0]);
}

#[test]
fn durable_events_replay_from_cursor_then_continue_live_and_reject_future_cursor() {
    let directory = tempfile::tempdir().expect("data directory");
    let (endpoint, port, durable) = spawn(directory.path());

    let (status, account) = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"firehose.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(
        status,
        200,
        "create account: {}",
        String::from_utf8_lossy(&account)
    );
    let did = json_string(&account, "did");
    let access = json_string(&account, "accessJwt");
    let mut creation = connect_subscribe(port, "?cursor=0", Duration::from_secs(5));
    for (index, kind) in ["#identity", "#account", "#commit", "#sync"]
        .into_iter()
        .enumerate()
    {
        let frame = try_read_frame(&mut creation).expect("account creation frame");
        assert_eq!(frame_cursor(&frame), Some(index as u64 + 1));
        assert!(contains(&frame, kind.as_bytes()), "expected {kind}");
    }
    assert_eq!(read_durable_state(&durable).last_cursor, 4);
    send_close(&mut creation);

    create_record(&endpoint, &did, &access, "one");
    let baseline = read_durable_state(&durable);

    let mut live = connect_subscribe(
        port,
        &format!("?cursor={}", baseline.last_cursor),
        Duration::from_secs(5),
    );
    create_record(&endpoint, &did, &access, "two");
    let live_frame = try_read_frame(&mut live).expect("live frame after saved cursor");
    assert_eq!(
        frame_cursor(&live_frame),
        Some(baseline.last_cursor + 1),
        "the live event must continue at the next cursor without a gap or duplicate"
    );
    send_close(&mut live);
    let advanced = read_durable_state(&durable);
    assert_eq!(advanced.last_cursor, baseline.last_cursor + 1);

    let mut replay = connect_subscribe(port, "?cursor=0", Duration::from_millis(800));
    let mut replayed = Vec::new();
    while let Some(frame) = try_read_frame(&mut replay) {
        if let Some(cursor) = frame_cursor(&frame) {
            replayed.push(cursor);
        }
    }
    send_close(&mut replay);
    assert!(
        !replayed.is_empty(),
        "durable replay from cursor 0 must return persisted events"
    );
    assert!(
        replayed.windows(2).all(|pair| pair[0] < pair[1]),
        "replayed cursors must be strictly increasing without duplicates: {replayed:?}"
    );
    assert!(
        replayed.contains(&advanced.last_cursor),
        "replay must include the latest durable commit cursor"
    );

    let mut future = connect_subscribe(
        port,
        &format!("?cursor={}", advanced.last_cursor + 100),
        Duration::from_secs(5),
    );
    let future_frame = try_read_frame(&mut future).expect("future cursor error frame");
    assert!(
        contains(&future_frame, b"FutureCursor"),
        "a cursor ahead of the log must be rejected with FutureCursor"
    );
    send_close(&mut future);
}
