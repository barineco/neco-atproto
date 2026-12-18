use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityTransport, ResolutionEnvironment, ResolutionObservation, ResolvingIdentity,
};
use neco_atproto_identity::types::{DidDocument, SourceKind};
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::persistent_state::{PersistenceFailure, PersistentStateStore};
use neco_atproto_pds::plc_directory::PlcDirectoryPort;
use neco_atproto_pds::signing::{
    BoundRepositoryKey, FileRepositoryKeyPort, PreparedRepositoryKey, RepositoryKeyPort,
    RepositoryPublicKey, RepositorySigningFailure,
};
use neco_atproto_pds::PdsBuilder;
use neco_atproto_repo::commit_verify::{verify_commit_signature, SigningKey};
use neco_atproto_repo::{
    verify_record_proof_car, CarArchive, CurrentHeadSnapshot, RecordProofLimits, RecordProofOutcome,
};
use serde_json::Value as IdentityJsonValue;

#[derive(Clone)]
struct ProductionKeyPort {
    secret: Arc<Mutex<neco_secp::SecretKey>>,
    bound: Arc<Mutex<BTreeSet<String>>>,
}

impl ProductionKeyPort {
    fn new() -> Self {
        Self::with_seed(0x51)
    }

    fn with_seed(seed: u8) -> Self {
        Self {
            secret: Arc::new(Mutex::new(
                neco_secp::SecretKey::from_bytes([seed; 32]).expect("repository key"),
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
        PreparedRepositoryKey::from_port("production-test-prepared-v1", self.public())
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
    submitted: Arc<Mutex<BTreeMap<String, SignedPlcOperation>>>,
    publication: Arc<Mutex<BTreeMap<String, DidDocument>>>,
    fail_after_publication: Arc<AtomicBool>,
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
        self.submitted
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "Network",
                )
            })?
            .insert(did.as_str().to_owned(), operation.clone());
        let document = state.document()?;
        self.publication
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "Network",
                )
            })?
            .insert(did.as_str().to_owned(), document);
        if self.fail_after_publication.load(Ordering::SeqCst) {
            return Err(IdentityFailure::new(
                IdentityFailureKind::Network,
                "pds_identity",
                "services/pds/tests/repo_compatibility.rs",
                "identity",
                "Network",
            ));
        }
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
    repository_key_override: Arc<Mutex<Option<RepositoryPublicKey>>>,
    fail_resolution: Arc<AtomicBool>,
}

impl DirectoryObservationResolver {
    fn from_directory(directory: &DirectorySubmissionPort) -> Self {
        Self {
            observed: directory.publication.clone(),
            repository_key_override: Arc::new(Mutex::new(None)),
            fail_resolution: Arc::new(AtomicBool::new(false)),
        }
    }

    fn with_repository_key_override(&self, key: RepositoryPublicKey) -> Self {
        Self {
            observed: self.observed.clone(),
            repository_key_override: Arc::new(Mutex::new(Some(key))),
            fail_resolution: self.fail_resolution.clone(),
        }
    }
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
            raw: &serde_json::Value,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Ok(ResolutionObservation::new(
                "resolve_did",
                "fixture-directory",
                raw.to_string().into_bytes(),
                SourceKind::Fixture,
            ))
        }

        if self.fail_resolution.load(Ordering::SeqCst) {
            return Err(IdentityFailure::new(
                IdentityFailureKind::Network,
                "pds_identity",
                "services/pds/tests/repo_compatibility.rs",
                "identity",
                "Network",
            ));
        }
        let document = self
            .observed
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "Network",
                )
            })?
            .get(did.as_str())
            .cloned()
            .ok_or(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "pds_identity",
                "services/pds/tests/repo_compatibility.rs",
                "identity",
                "DidNotFound",
            ))?;
        let encoded =
            necoherence::semantic_codegen_runtime::encode_json(document.raw()).map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::MalformedResponse,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "InvalidResponse",
                )
            })?;
        let mut document: IdentityJsonValue = serde_json::from_str(&encoded).map_err(|_| {
            IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                "pds_identity",
                "services/pds/tests/repo_compatibility.rs",
                "identity",
                "InvalidResponse",
            )
        })?;
        if let Some(key) = self
            .repository_key_override
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "Network",
                )
            })?
            .as_ref()
        {
            let multibase = key
                .did_key()
                .strip_prefix("did:key:")
                .ok_or(IdentityFailure::new(
                    IdentityFailureKind::InvalidSyntax,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "InvalidDidKey",
                ))?
                .to_owned();
            let Some(IdentityJsonValue::Array(methods)) = document.get_mut("verificationMethod")
            else {
                return Err(IdentityFailure::new(
                    IdentityFailureKind::MalformedResponse,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "InvalidResponse",
                ));
            };
            let Some(IdentityJsonValue::Object(method)) = methods.first_mut() else {
                return Err(IdentityFailure::new(
                    IdentityFailureKind::MalformedResponse,
                    "pds_identity",
                    "services/pds/tests/repo_compatibility.rs",
                    "identity",
                    "InvalidResponse",
                ));
            };
            method.insert(
                "publicKeyMultibase".to_owned(),
                IdentityJsonValue::String(multibase),
            );
        }
        observe_document(&document)
    }
}

fn spawn_with_store(
    directory: &Path,
    key_port: ProductionKeyPort,
    plc_directory: DirectorySubmissionPort,
    resolver: DirectoryObservationResolver,
    declared_endpoint: Option<&str>,
) -> (String, PersistentStateStore) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let endpoint = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("address").port()
    );
    let declared_endpoint = declared_endpoint.unwrap_or(&endpoint).to_owned();
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([0x42; 32])
        .pds_endpoint(&declared_endpoint)
        .plc_signer(Arc::new(
            PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
        ))
        .repository_key_port(Arc::new(key_port))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            resolver,
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(plc_directory))
        .data_dir(directory)
        .build_file()
        .expect("production PDS");
    let durable = app.persistent_state().expect("durable state");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    (endpoint, durable)
}

fn spawn(
    directory: &Path,
    key_port: ProductionKeyPort,
    plc_directory: DirectorySubmissionPort,
    resolver: DirectoryObservationResolver,
    declared_endpoint: Option<&str>,
) -> String {
    spawn_with_store(
        directory,
        key_port,
        plc_directory,
        resolver,
        declared_endpoint,
    )
    .0
}

fn spawn_file(
    directory: &Path,
    key_port: FileRepositoryKeyPort,
    plc_directory: DirectorySubmissionPort,
    resolver: DirectoryObservationResolver,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let endpoint = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("address").port()
    );
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([0x42; 32])
        .pds_endpoint(&endpoint)
        .plc_signer(Arc::new(
            PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
        ))
        .repository_key_port(Arc::new(key_port))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            resolver,
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(plc_directory))
        .data_dir(directory)
        .build_file()
        .expect("production file-key PDS");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    endpoint
}

fn post(endpoint: &str, nsid: &str, bearer: Option<&str>, body: &str) -> (u16, Vec<u8>) {
    request(
        endpoint,
        "POST",
        &format!("/xrpc/{nsid}"),
        bearer,
        body.as_bytes(),
    )
}

fn get(endpoint: &str, path: &str) -> (u16, Vec<u8>) {
    request(endpoint, "GET", path, None, &[])
}

fn request(
    endpoint: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let address = endpoint.strip_prefix("http://").expect("HTTP endpoint");
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .expect("timeout");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    )
    .expect("request head");
    if let Some(token) = bearer {
        write!(stream, "Authorization: Bearer {token}\r\n").expect("authorization");
    }
    stream.write_all(b"\r\n").expect("head end");
    stream.write_all(body).expect("request body");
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

fn copy_directory(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).expect("destination");
    for entry in std::fs::read_dir(source).expect("source") {
        let entry = entry.expect("entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy");
        }
    }
}

fn production_account() -> (
    tempfile::TempDir,
    String,
    String,
    String,
    ProductionKeyPort,
    PersistentStateStore,
) {
    let directory = tempfile::tempdir().expect("data directory");
    let key_port = ProductionKeyPort::new();
    let plc_directory = DirectorySubmissionPort::default();
    let resolver = DirectoryObservationResolver::from_directory(&plc_directory);
    let (endpoint, durable) = spawn_with_store(
        directory.path(),
        key_port.clone(),
        plc_directory,
        resolver,
        None,
    );
    let (status, account) = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"proof.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(
        status,
        200,
        "create account: {}",
        String::from_utf8_lossy(&account)
    );
    let did = json_string(&account, "did");
    let access = json_string(&account, "accessJwt");
    (directory, endpoint, did, access, key_port, durable)
}

fn apply_post(endpoint: &str, did: &str, access: &str, rkey: &str) -> serde_json::Value {
    let (status, body) = post(
        endpoint,
        "com.atproto.repo.applyWrites",
        Some(access),
        &format!(
            r#"{{"repo":"{did}","validate":true,"writes":[{{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"{rkey}","value":{{"$type":"app.bsky.feed.post","text":"proof","createdAt":"2026-07-17T00:00:00Z"}}}}]}}"#
        ),
    );
    assert_eq!(
        status,
        200,
        "applyWrites: {}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).expect("applyWrites JSON")
}

fn apply_writes_optional_wire_fields() {
    let context = neco_atproto::initialize_lexicon().expect("lexicon context");
    let neco_atproto::adapter::CodecLookup::Codec(codec) =
        neco_atproto::adapter::codec("com.atproto.repo.applyWrites@/defs/main/output/schema")
            .expect("applyWrites codec lookup")
    else {
        panic!("applyWrites output codec");
    };
    for value in [
        serde_json::json!({}),
        serde_json::json!({"commit":{"cid":"bafyreic2w4vu4xgucmfbqxt3z7jol2mk4xjv2l7zv5b6jy6z2sg5r4a4oe","rev":"3m2qhmxj3jk2a"}}),
        serde_json::json!({"results":[]}),
        serde_json::json!({"commit":{"cid":"bafyreic2w4vu4xgucmfbqxt3z7jol2mk4xjv2l7zv5b6jy6z2sg5r4a4oe","rev":"3m2qhmxj3jk2a"},"results":[]}),
    ] {
        codec
            .decode(
                context,
                &serde_json::to_string(&value).expect("applyWrites JSON"),
            )
            .expect("optional applyWrites output");
    }
    let (_directory, endpoint, did, access, _key_port, _durable) = production_account();
    let output = apply_post(&endpoint, &did, &access, "optional");
    assert!(output.get("commit").is_some());
    assert!(output.get("results").is_some());
}

fn apply_writes_failure_preserves_head() {
    let (_directory, endpoint, did, access, _key_port, durable) = production_account();
    apply_post(&endpoint, &did, &access, "stable");
    let before = get(
        &endpoint,
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
    );
    assert_eq!(before.0, 200);
    let before_events = durable.all_events().expect("all events");
    let cases = [
        (
            Some(access.as_str()),
            400,
            format!(
                r#"{{"repo":"{did}","swapCommit":"bafyreic2w4vu4xgucmfbqxt3z7jol2mk4xjv2l7zv5b6jy6z2sg5r4a4oe","writes":[{{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"stable"}}]}}"#
            ),
        ),
        (
            Some(access.as_str()),
            400,
            format!(
                r#"{{"repo":"{did}","validate":true,"writes":[{{"$type":"com.atproto.repo.applyWrites#update","collection":"app.bsky.feed.post","rkey":"stable","value":{{"$type":"app.bsky.feed.post","text":"missing date"}}}}]}}"#
            ),
        ),
        (
            None,
            401,
            format!(
                r#"{{"repo":"{did}","writes":[{{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"stable"}}]}}"#
            ),
        ),
        (
            Some("invalid-session"),
            401,
            format!(
                r#"{{"repo":"{did}","writes":[{{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"stable"}}]}}"#
            ),
        ),
    ];
    for (bearer, expected_status, body) in cases {
        let (status, error) = post(&endpoint, "com.atproto.repo.applyWrites", bearer, &body);
        assert_eq!(
            status,
            expected_status,
            "failure body: {}",
            String::from_utf8_lossy(&error)
        );
        let after = get(
            &endpoint,
            &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
        );
        assert_eq!(after, before);
        let after_events = durable.all_events().expect("all events");
        assert_eq!(
            after_events, before_events,
            "failed applyWrites must preserve all durable declarations"
        );
    }
}

fn ample_proof_limits() -> RecordProofLimits {
    RecordProofLimits {
        max_total_bytes: 4 * 1024 * 1024,
        max_block_count: 4_096,
        max_block_bytes: 1024 * 1024,
        max_depth: 128,
    }
}

fn signing_key_of(key_port: &ProductionKeyPort) -> SigningKey {
    let public = key_port.public();
    SigningKey::new(
        public.key().algorithm(),
        public.key().compressed_public_key(),
    )
    .expect("repository public key")
}

fn head_snapshot(car: &[u8], did: &str) -> CurrentHeadSnapshot {
    let archive = CarArchive::from_bytes(car).expect("proof CAR");
    let head = archive.roots().first().expect("proof root").clone();
    CurrentHeadSnapshot::verify(archive.blockstore(), did, head, "compatibility")
        .expect("current head")
}

fn get_record_proof() {
    let (_directory, endpoint, did, access, key_port, _durable) = production_account();
    let output = apply_post(&endpoint, &did, &access, "included");
    let included_cid = output
        .pointer("/results/0/cid")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| neco_atproto_core::Cid::new(value).ok())
        .expect("record CID");
    let key = signing_key_of(&key_port);

    let (status, inclusion_car) = get(
        &endpoint,
        &format!("/xrpc/com.atproto.sync.getRecord?did={did}&collection=app.bsky.feed.post&rkey=included"),
    );
    assert_eq!(status, 200);
    let (status, exclusion_car) = get(
        &endpoint,
        &format!(
            "/xrpc/com.atproto.sync.getRecord?did={did}&collection=app.bsky.feed.post&rkey=absent"
        ),
    );
    assert_eq!(status, 200);

    let inclusion_head = head_snapshot(&inclusion_car, &did);
    let exclusion_head = head_snapshot(&exclusion_car, &did);
    let inclusion_path = "app.bsky.feed.post/included";
    let exclusion_path = "app.bsky.feed.post/absent";

    verify_record_proof_car(
        &inclusion_car,
        &inclusion_head,
        &inclusion_head,
        inclusion_path,
        RecordProofOutcome::Inclusion(included_cid.clone()),
        &key,
        ample_proof_limits(),
    )
    .expect("inclusion proof verifies");
    verify_record_proof_car(
        &exclusion_car,
        &exclusion_head,
        &exclusion_head,
        exclusion_path,
        RecordProofOutcome::Exclusion,
        &key,
        ample_proof_limits(),
    )
    .expect("exclusion proof verifies");

    assert!(
        verify_record_proof_car(
            &inclusion_car,
            &inclusion_head,
            &inclusion_head,
            "app.bsky.feed.post/other",
            RecordProofOutcome::Inclusion(included_cid.clone()),
            &key,
            ample_proof_limits(),
        )
        .is_err(),
        "inclusion proof must not verify for a different path"
    );

    assert!(
        CurrentHeadSnapshot::verify(
            CarArchive::from_bytes(&inclusion_car)
                .expect("archive")
                .blockstore(),
            "did:plc:wrongsubject",
            CarArchive::from_bytes(&inclusion_car)
                .expect("archive")
                .roots()
                .first()
                .expect("root")
                .clone(),
            "compatibility",
        )
        .is_err(),
        "head snapshot must reject a different DID"
    );

    apply_post(&endpoint, &did, &access, "advance");
    let (status, advanced_repo) = get(
        &endpoint,
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
    );
    assert_eq!(status, 200);
    let advanced_archive = CarArchive::from_bytes(&advanced_repo).expect("advanced repo");
    let advanced_head = CurrentHeadSnapshot::verify(
        advanced_archive.blockstore(),
        &did,
        advanced_archive.roots().first().expect("root").clone(),
        "compatibility",
    )
    .expect("advanced head");
    assert!(
        verify_record_proof_car(
            &inclusion_car,
            &advanced_head,
            &advanced_head,
            inclusion_path,
            RecordProofOutcome::Inclusion(included_cid.clone()),
            &key,
            ample_proof_limits(),
        )
        .is_err(),
        "a stale proof must not verify against an advanced head"
    );

    assert!(
        verify_record_proof_car(
            &inclusion_car,
            &inclusion_head,
            &inclusion_head,
            inclusion_path,
            RecordProofOutcome::Inclusion(included_cid.clone()),
            &key,
            RecordProofLimits {
                max_total_bytes: 1,
                max_block_count: 0,
                max_block_bytes: 1,
                max_depth: 1,
            },
        )
        .is_err(),
        "proof verification must reject inputs beyond the declared limits"
    );

    assert!(
        verify_record_proof_car(
            &inclusion_car,
            &inclusion_head,
            &inclusion_head,
            inclusion_path,
            RecordProofOutcome::Exclusion,
            &key,
            ample_proof_limits(),
        )
        .is_err(),
        "an inclusion proof must not verify an exclusion claim"
    );
}

fn repository_export() {
    let (_directory, endpoint, did, access, key_port, _durable) = production_account();
    let output = apply_post(&endpoint, &did, &access, "exported");
    let record_cid = output
        .pointer("/results/0/cid")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| neco_atproto_core::Cid::new(value).ok())
        .expect("record CID");
    apply_post(&endpoint, &did, &access, "second");

    let (status, car) = get(
        &endpoint,
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
    );
    assert_eq!(status, 200);
    assert!(!car.is_empty(), "getRepo must return a bounded CAR stream");

    let archive = CarArchive::from_bytes(&car).expect("repository CAR");
    let root = archive.roots().first().expect("root").clone();
    let key = signing_key_of(&key_port);

    let mut block_count = 0;
    for (cid, bytes) in archive.blockstore().iter() {
        let binary = neco_atproto_repo::core_cid_to_binary(cid).expect("binary CID");
        assert_eq!(
            neco_cid::Cid::compute(binary.codec(), bytes).expect("CID"),
            binary,
            "every exported block CID must match its bytes"
        );
        block_count += 1;
    }
    assert!(
        block_count >= 2,
        "export must include commit and MST blocks"
    );

    let (_, commit, verified_root) = neco_atproto_repo::import_repo(&car).expect("import export");
    assert_eq!(
        verified_root, root,
        "reported root must equal the signed head"
    );
    verify_commit_signature(&commit, &key).expect("signed head");
    let snapshot = CurrentHeadSnapshot::verify(archive.blockstore(), &did, root.clone(), "export")
        .expect("current head from export");
    verify_record_proof_car(
        &car,
        &snapshot,
        &snapshot,
        "app.bsky.feed.post/exported",
        RecordProofOutcome::Inclusion(record_cid),
        &key,
        ample_proof_limits(),
    )
    .expect("export verifies as an inclusion proof for a reachable record");

    let (roots, entries) = neco_car::parse_v1(&car).expect("CAR").into_parts();
    let mut owned = entries
        .into_iter()
        .map(neco_car::CarEntry::into_parts)
        .collect::<Vec<_>>();
    let binary_root = neco_atproto_repo::core_cid_to_binary(&root).expect("binary root");
    let root_index = owned
        .iter()
        .position(|(cid, _)| cid == &binary_root)
        .expect("root block present");
    owned[root_index].1[0] ^= 1;
    let corrupt_blocks = owned
        .iter()
        .map(|(cid, bytes)| (cid.clone(), bytes.as_slice()))
        .collect::<Vec<_>>();
    let corrupt = neco_car::write_v1(&roots, &corrupt_blocks).expect("corrupt CAR");
    assert!(
        neco_atproto_repo::import_repo(&corrupt).is_err(),
        "a corrupted block must fail verification"
    );

    assert!(
        CurrentHeadSnapshot::verify(archive.blockstore(), "did:plc:wrongexport", root, "export")
            .is_err(),
        "export head must reject a different DID"
    );
}

fn production_create_write_restart_and_authority_mutations_are_distinguished() {
    let directory = tempfile::tempdir().expect("data directory");
    let key_port = ProductionKeyPort::new();
    let plc_directory = DirectorySubmissionPort::default();
    let resolver = DirectoryObservationResolver::from_directory(&plc_directory);
    let endpoint = spawn(
        directory.path(),
        key_port.clone(),
        plc_directory.clone(),
        resolver.clone(),
        None,
    );

    let (status, account_body) = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200);
    let did = json_string(&account_body, "did");
    let access = json_string(&account_body, "accessJwt");
    let (status, bob_body) = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"bob.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200);
    let bob_did = json_string(&bob_body, "did");
    assert_ne!(
        key_port.public().did_key(),
        PdsSigningKey::from_bytes([0x42; 32])
            .expect("PLC key")
            .did_key()
    );

    let wrong_repo = post(
        &endpoint,
        "com.atproto.repo.createRecord",
        Some(&access),
        r#"{"repo":"did:plc:wrong","collection":"app.bsky.feed.post","rkey":"wrong","record":{"$type":"app.bsky.feed.post","text":"wrong","createdAt":"2026-07-17T00:00:00Z"}}"#,
    );
    assert_eq!(wrong_repo.0, 403);
    let bearer_mismatch = post(
        &endpoint,
        "com.atproto.repo.createRecord",
        Some(&access),
        &format!(
            r#"{{"repo":"{bob_did}","collection":"app.bsky.feed.post","rkey":"wrong-bearer","record":{{"$type":"app.bsky.feed.post","text":"wrong","createdAt":"2026-07-17T00:00:00Z"}}}}"#
        ),
    );
    assert_eq!(bearer_mismatch.0, 403);

    let (status, _) = post(
        &endpoint,
        "com.atproto.repo.createRecord",
        Some(&access),
        &format!(
            r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"first","record":{{"$type":"app.bsky.feed.post","text":"hello","createdAt":"2026-07-17T00:00:00Z"}}}}"#
        ),
    );
    assert_eq!(status, 200);

    let restarted_dir = tempfile::tempdir().expect("restarted dir");
    copy_directory(directory.path(), restarted_dir.path());
    let second_endpoint = spawn(
        restarted_dir.path(),
        key_port.clone(),
        plc_directory.clone(),
        resolver.clone(),
        Some(&endpoint),
    );
    let (status, record) = get(
        &second_endpoint,
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.feed.post&rkey=first"
        ),
    );
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&record)
            .expect("record JSON")
            .pointer("/value"),
        Some(&serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "hello",
            "createdAt": "2026-07-17T00:00:00Z",
        }))
    );

    let (status, car) = get(
        &second_endpoint,
        &format!("/xrpc/com.atproto.sync.getRepo?did={did}"),
    );
    assert_eq!(status, 200);
    let (_, commit, _) = neco_atproto_repo::import_repo(&car).expect("repository CAR");
    let repository_public = key_port.public();
    let key = SigningKey::new(
        repository_public.key().algorithm(),
        repository_public.key().compressed_public_key(),
    )
    .expect("signing key");
    verify_commit_signature(&commit, &key).expect("signed head");

    for mutation in ["key", "resolver-repository-key"] {
        let copy = tempfile::tempdir().expect("copy");
        copy_directory(directory.path(), copy.path());
        let startup_key_port = if mutation == "key" {
            let rotated = ProductionKeyPort::with_seed(0x61);
            rotated
                .bound
                .lock()
                .expect("bound mutex")
                .insert(did.clone());
            rotated
                .bound
                .lock()
                .expect("bound mutex")
                .insert(bob_did.clone());
            rotated
        } else {
            key_port.clone()
        };
        let startup_resolver = if mutation == "resolver-repository-key" {
            resolver.with_repository_key_override(ProductionKeyPort::with_seed(0x71).public())
        } else {
            resolver.clone()
        };
        let result = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([0x42; 32])
            .pds_endpoint(&endpoint)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
            ))
            .repository_key_port(Arc::new(startup_key_port))
            .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
                startup_resolver,
                ResolutionEnvironment::Development,
            ))))
            .plc_directory(Arc::new(plc_directory.clone()))
            .data_dir(copy.path())
            .build_file();
        let error = match result {
            Ok(_) => panic!("mutation {mutation} must fail"),
            Err(error) => error,
        };
        if mutation == "resolver-repository-key" {
            assert!(
                format!("{error:?}").contains("DidDocumentMismatch"),
                "resolver key mutation must report DID document/key mismatch: {error:?}"
            );
        }
    }
}

fn nonempty_v1_requires_verified_authority_migration() {
    let source = tempfile::tempdir().expect("source data directory");
    let source_key_port = FileRepositoryKeyPort::open(source.path().join("repository-keys"))
        .expect("source key port");
    let plc_directory = DirectorySubmissionPort::default();
    let resolver = DirectoryObservationResolver::from_directory(&plc_directory);
    let endpoint = spawn_file(
        source.path(),
        source_key_port,
        plc_directory.clone(),
        resolver.clone(),
    );
    let (status, account_body) = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200);
    let did = json_string(&account_body, "did");
    let access = json_string(&account_body, "accessJwt");
    assert_eq!(
        post(
            &endpoint,
            "com.atproto.repo.createRecord",
            Some(&access),
            &format!(
                r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"before-migration","record":{{"$type":"app.bsky.feed.post","text":"preserved","createdAt":"2026-07-17T00:00:00Z"}}}}"#
            ),
        )
        .0,
        200
    );

    for version in [1u32, 6u32] {
        let legacy = tempfile::tempdir().expect("legacy dir");
        let state_path = legacy.path().join("pds-state.json");
        std::fs::write(
            &state_path,
            format!(r#"{{"schema_version":{version}}}"#).as_bytes(),
        )
        .expect("write legacy json");
        let legacy_key_port = FileRepositoryKeyPort::open(legacy.path().join("repository-keys"))
            .expect("legacy key port");
        let blocked = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([0x42; 32])
            .pds_endpoint(&endpoint)
            .plc_signer(Arc::new(
                PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
            ))
            .repository_key_port(Arc::new(legacy_key_port))
            .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
                resolver.clone(),
                ResolutionEnvironment::Development,
            ))))
            .plc_directory(Arc::new(plc_directory.clone()))
            .data_dir(legacy.path())
            .build_file();
        let err = match blocked {
            Err(err) => err,
            Ok(_) => panic!("legacy pds-state.json v{version} must be rejected"),
        };
        let mut cursor: Option<&(dyn std::error::Error + 'static)> = Some(&err);
        let mut found = None;
        while let Some(cause) = cursor {
            if let Some(failure) = cause.downcast_ref::<PersistenceFailure>() {
                found = Some(failure);
                break;
            }
            cursor = cause.source();
        }
        assert!(
            matches!(
                found,
                Some(PersistenceFailure::UnsupportedSchemaVersion(v)) if *v == version
            ),
            "expected UnsupportedSchemaVersion({version}), got {err:?}"
        );
    }
}

fn production_create_account_reaches_file_key_prepare_and_bind() {
    let directory = tempfile::tempdir().expect("data directory");
    let file_port = FileRepositoryKeyPort::open(directory.path().join("repository-keys"))
        .expect("file key port");
    let plc_directory = DirectorySubmissionPort::default();
    let resolver = DirectoryObservationResolver::from_directory(&plc_directory);
    let endpoint = spawn_file(directory.path(), file_port, plc_directory, resolver);
    let (status, account_body) = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(status, 200);
    let did = json_string(&account_body, "did");
    let access = json_string(&account_body, "accessJwt");
    let (status, _) = post(
        &endpoint,
        "com.atproto.repo.createRecord",
        Some(&access),
        &format!(
            r#"{{"repo":"{did}","collection":"app.bsky.feed.post","rkey":"file","record":{{"$type":"app.bsky.feed.post","text":"file key","createdAt":"2026-07-17T00:00:00Z"}}}}"#
        ),
    );
    assert_eq!(status, 200);
    assert_eq!(
        std::fs::read_dir(directory.path().join("repository-keys").join("prepared"))
            .expect("prepared directory")
            .count(),
        0
    );
    assert_eq!(
        std::fs::read_dir(directory.path().join("repository-keys"))
            .expect("key directory")
            .filter_map(Result::ok)
            .filter(|entry| entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false))
            .count(),
        1
    );
}

fn published_plc_genesis_resumes_after_unknown_submit_response_and_restart() {
    let directory = tempfile::tempdir().expect("data directory");
    let file_port = FileRepositoryKeyPort::open(directory.path().join("repository-keys"))
        .expect("file key port");
    let plc_directory = DirectorySubmissionPort::default();
    plc_directory
        .fail_after_publication
        .store(true, Ordering::SeqCst);
    let resolver = DirectoryObservationResolver::from_directory(&plc_directory);
    resolver.fail_resolution.store(true, Ordering::SeqCst);
    let endpoint = spawn_file(
        directory.path(),
        file_port.clone(),
        plc_directory.clone(),
        resolver.clone(),
    );

    let failed = post(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(failed.0, 500);
    let snapshot_copy = tempfile::tempdir().expect("snapshot copy");
    copy_directory(directory.path(), snapshot_copy.path());
    {
        let store = PersistentStateStore::open(snapshot_copy.path()).expect("snapshot store");
        let geneses = store.all_pending_plc_geneses().expect("pending geneses");
        assert_eq!(geneses.len(), 1);
    }
    assert_eq!(
        std::fs::read_dir(directory.path().join("repository-keys").join("prepared"))
            .expect("prepared directory")
            .count(),
        1
    );

    plc_directory
        .fail_after_publication
        .store(false, Ordering::SeqCst);
    resolver.fail_resolution.store(false, Ordering::SeqCst);

    let resumed_dir = tempfile::tempdir().expect("resumed copy");
    copy_directory(directory.path(), resumed_dir.path());
    let resumed_key_port = FileRepositoryKeyPort::open(resumed_dir.path().join("repository-keys"))
        .expect("resumed key port");
    let resumed_endpoint = spawn_file(
        resumed_dir.path(),
        resumed_key_port,
        plc_directory.clone(),
        resolver,
    );
    let resumed = post(
        &resumed_endpoint,
        "com.atproto.server.createSession",
        None,
        r#"{"identifier":"alice.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(resumed.0, 200);
    assert_eq!(
        plc_directory
            .submitted
            .lock()
            .expect("submitted genesis")
            .len(),
        1
    );
    assert_eq!(
        std::fs::read_dir(resumed_dir.path().join("repository-keys").join("prepared"))
            .expect("prepared directory")
            .count(),
        0
    );
}

type Scenario = (&'static str, fn());

const SCENARIOS: &[Scenario] = &[
    (
        "apply_writes_optional_wire_fields",
        apply_writes_optional_wire_fields,
    ),
    (
        "apply_writes_failure_preserves_head",
        apply_writes_failure_preserves_head,
    ),
    (
        "repository_signer",
        production_create_write_restart_and_authority_mutations_are_distinguished,
    ),
    (
        "nonempty_v1_authority_migration",
        nonempty_v1_requires_verified_authority_migration,
    ),
    (
        "file_key_prepare_and_bind",
        production_create_account_reaches_file_key_prepare_and_bind,
    ),
    (
        "plc_genesis_resume",
        published_plc_genesis_resumes_after_unknown_submit_response_and_restart,
    ),
    ("get_record_proof", get_record_proof),
    ("repository_export", repository_export),
];

fn run_selected(selected: &[&Scenario]) -> usize {
    let mut passed = 0;
    let mut failures = Vec::new();
    for (name, scenario) in selected {
        print!("scenario {name} ... ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(scenario)) {
            Ok(()) => {
                passed += 1;
                println!("ok");
            }
            Err(_) => {
                failures.push(*name);
                println!("FAILED");
            }
        }
    }
    if !failures.is_empty() {
        println!("failed scenarios: {}", failures.join(", "));
        std::process::exit(1);
    }
    passed
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut exact_scenarios: Option<Vec<String>> = None;
    let mut require_count: Option<usize> = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--exact-scenarios" => {
                let value = arguments
                    .get(index + 1)
                    .expect("--exact-scenarios requires a comma-separated value");
                exact_scenarios = Some(value.split(',').map(str::to_owned).collect());
                index += 2;
            }
            "--require-count" => {
                let value = arguments
                    .get(index + 1)
                    .expect("--require-count requires a value");
                require_count = Some(value.parse().expect("--require-count must be an integer"));
                index += 2;
            }
            "--list" => {
                for (name, _) in SCENARIOS {
                    println!("{name}");
                }
                return;
            }
            other => {
                println!("unrecognized argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let selected: Vec<&Scenario> = match &exact_scenarios {
        Some(names) => names
            .iter()
            .map(|name| {
                SCENARIOS
                    .iter()
                    .find(|(candidate, _)| candidate == name)
                    .unwrap_or_else(|| panic!("unknown scenario: {name}"))
            })
            .collect(),
        None => SCENARIOS.iter().collect(),
    };

    let passed = run_selected(&selected);
    if let Some(required) = require_count {
        assert_eq!(
            passed, required,
            "expected exactly {required} scenarios to pass, observed {passed}"
        );
    }
}
