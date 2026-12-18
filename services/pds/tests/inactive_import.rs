//! 取り込みと欠落素材の一覧を公開経路で観測する検査。

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use neco_atproto_core::{Cid, Did, Handle, Nsid, RecordKey};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityTransport, ResolutionEnvironment, ResolutionObservation, ResolvingIdentity,
};
use neco_atproto_identity::types::{DidDocument, SourceKind};
use neco_atproto_identity::EcdsaSignature;
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::plc_directory::PlcDirectoryPort;
use neco_atproto_pds::signing::{
    BoundRepositoryKey, PreparedRepositoryKey, RepositoryKeyPort, RepositoryPublicKey,
    RepositorySigningFailure,
};
use neco_atproto_pds::PdsBuilder;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner, VerifiedUnsignedCommit};
use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::UnsignedCommitData;
use neco_cbor::CborValue;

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
        PreparedRepositoryKey::from_port("inactive-import-prepared-v1", self.public())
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
                    "services/pds/tests/inactive_import.rs",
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
                        "services/pds/tests/inactive_import.rs",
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
                    "services/pds/tests/inactive_import.rs",
                    "identity",
                    "Network",
                )
            })?
            .get(did.as_str())
            .cloned()
            .ok_or(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "pds_identity",
                "services/pds/tests/inactive_import.rs",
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
    DirectorySubmissionPort,
    neco_atproto_pds::persistent_state::PersistentStateStore,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let endpoint = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("address").port()
    );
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
        .plc_directory(Arc::new(plc_directory.clone()))
        .data_dir(directory)
        .build_file()
        .expect("production PDS");
    let durable = app.persistent_state().expect("durable state");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    (endpoint, plc_directory, durable)
}

fn request(
    endpoint: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<u8>) {
    let address = endpoint.strip_prefix("http://").expect("HTTP endpoint");
    let mut stream = TcpStream::connect(address).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(60)))
        .expect("timeout");
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    )
    .expect("request head");
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").expect("header");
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

fn post_json(endpoint: &str, nsid: &str, bearer: Option<&str>, body: &str) -> (u16, Vec<u8>) {
    let mut headers = vec![("content-type", "application/json")];
    let bearer_value = bearer.map(|token| format!("Bearer {token}"));
    if let Some(value) = &bearer_value {
        headers.push(("authorization", value));
    }
    request(
        endpoint,
        "POST",
        &format!("/xrpc/{nsid}"),
        &headers,
        body.as_bytes(),
    )
}

fn import_repo(endpoint: &str, bearer: &str, car: &[u8]) -> (u16, Vec<u8>) {
    let authorization = format!("Bearer {bearer}");
    request(
        endpoint,
        "POST",
        "/xrpc/com.atproto.repo.importRepo",
        &[
            ("authorization", &authorization),
            ("content-type", "application/vnd.ipld.car"),
        ],
        car,
    )
}

fn list_missing_blobs(endpoint: &str, bearer: &str, query: &str) -> (u16, serde_json::Value) {
    let authorization = format!("Bearer {bearer}");
    let (status, body) = request(
        endpoint,
        "GET",
        &format!("/xrpc/com.atproto.repo.listMissingBlobs{query}"),
        &[("authorization", &authorization)],
        &[],
    );
    (
        status,
        serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
    )
}

fn json_string(bytes: &[u8], name: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .expect("JSON")
        .get(name)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("{name} is absent"))
        .to_owned()
}

fn error_message(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

fn compute_blob_cid(bytes: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, bytes)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("blob CID")
}

struct SeedSigner(neco_secp::SecretKey);

impl CommitSigner for SeedSigner {
    fn sign(&self, unsigned: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        self.0
            .sign_ecdsa_prehash(unsigned.prehash().expect("prehash"))
            .map(|signature| signature.to_bytes())
            .map_err(CommitSignError::K256)
    }

    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.0
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(CommitSignError::K256)
    }
}

fn cid_link(cid: &Cid) -> CborValue {
    let mut payload = vec![0];
    payload.extend_from_slice(
        &neco_cid::Cid::from_multibase(cid.as_str())
            .expect("CID")
            .to_bytes(),
    );
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}

fn repository_car(did: &Did, revision: &str, signer_seed: u8, blobs: &[(Cid, &str)]) -> Vec<u8> {
    let blob_values = blobs
        .iter()
        .map(|(cid, mime)| {
            CborValue::Map(vec![
                (
                    CborValue::Text("$type".to_owned()),
                    CborValue::Text("blob".to_owned()),
                ),
                (CborValue::Text("ref".to_owned()), cid_link(cid)),
                (
                    CborValue::Text("mimeType".to_owned()),
                    CborValue::Text((*mime).to_owned()),
                ),
                (CborValue::Text("size".to_owned()), CborValue::Unsigned(4)),
            ])
        })
        .collect();
    let record_bytes = neco_cbor::encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("$type".to_owned()),
            CborValue::Text("app.bsky.feed.post".to_owned()),
        ),
        (
            CborValue::Text("text".to_owned()),
            CborValue::Text("inactive import".to_owned()),
        ),
        (
            CborValue::Text("blobs".to_owned()),
            CborValue::Array(blob_values),
        ),
    ]))
    .expect("record");
    let record_cid = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("record CID");
    let mut store = MemoryBlockStore::new();
    store
        .write_block(record_cid.clone(), record_bytes)
        .expect("record block");
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new(did.as_str()).expect("identifier"),
        Nsid::new("app.bsky.feed.post").expect("collection"),
        RecordKey::new("inactive").expect("record key"),
    );
    let signer = SeedSigner(neco_secp::SecretKey::from_bytes([signer_seed; 32]).expect("signer"));
    let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
        .apply(
            &store,
            &signer,
            None,
            did.as_str(),
            &neco_atproto_core::Tid::next(None, 1, 0).expect("revision"),
        )
        .expect("MST");
    let data = prepared.signed_commit().data().clone();
    for (cid, bytes) in prepared.into_publication().staged_blocks() {
        store
            .write_block(cid.clone(), bytes.clone())
            .expect("staged block");
    }
    let unsigned =
        UnsignedCommitData::new(did.as_str().to_owned(), revision.to_owned(), data, None)
            .expect("commit");
    let digest =
        neco_sha2::Sha256::digest(&unsigned.unsigned_bytes().expect("unsigned")).expect("SHA-256");
    let signature = signer
        .0
        .sign_ecdsa_prehash(digest)
        .expect("signature")
        .to_bytes();
    let commit = unsigned.with_sig(EcdsaSignature::from_array(signature));
    let signed_bytes = commit.signed_bytes().expect("signed commit");
    let root = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &signed_bytes)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("root CID");
    store
        .write_block(root.clone(), signed_bytes)
        .expect("commit block");
    neco_atproto_repo::export_repo(&store, &root).expect("CAR")
}

fn create_inactive_account(endpoint: &str, handle: &str) -> (String, String) {
    let (status, account) = post_json(
        endpoint,
        "com.atproto.server.createAccount",
        None,
        &format!(r#"{{"handle":"{handle}","password":"correct horse battery staple"}}"#),
    );
    assert_eq!(
        status,
        200,
        "create account: {}",
        String::from_utf8_lossy(&account)
    );
    let did = json_string(&account, "did");
    let access = json_string(&account, "accessJwt");
    let (status, deactivated) = post_json(
        endpoint,
        "com.atproto.server.deactivateAccount",
        Some(&access),
        "{}",
    );
    assert_eq!(
        status,
        200,
        "deactivate account: {}",
        String::from_utf8_lossy(&deactivated)
    );
    (did, access)
}

#[test]
fn inactive_import_validates_candidate_signature_did_revision_and_blob_inventory() {
    let directory = tempfile::tempdir().expect("data directory");
    let (endpoint, _plc, durable) = spawn(directory.path());
    let (did_string, access) = create_inactive_account(&endpoint, "importer.test");
    let did = Did::new(&did_string).expect("account DID");
    let repo_head_before_import = durable
        .get_repo_head(&did_string)
        .expect("repo head before import");

    let blob = b"blob";
    let blob_cid = compute_blob_cid(blob);
    let valid = repository_car(
        &did,
        "3k7c4o5j7z2ab",
        0x51,
        &[(blob_cid.clone(), "image/png")],
    );

    let (status, body) = import_repo(&endpoint, &access, &valid);
    assert_eq!(
        status,
        200,
        "valid import must succeed: {}",
        String::from_utf8_lossy(&body)
    );

    assert!(
        durable
            .get_inactive_import_candidate(&did_string)
            .expect("candidate lookup")
            .is_some(),
        "importRepo must persist an inactive candidate"
    );
    assert_eq!(
        durable
            .get_repo_head(&did_string)
            .expect("repo head after import"),
        repo_head_before_import,
        "importRepo must not change the published repository head"
    );

    let other = Did::new("did:plc:otherimporter").expect("other DID");
    let wrong_did = repository_car(&other, "3k7c4o5j7z2ac", 0x51, &[]);
    let (_, body) = import_repo(&endpoint, &access, &wrong_did);
    assert!(
        error_message(&body).contains("DidMismatch"),
        "different DID must be rejected: {}",
        String::from_utf8_lossy(&body)
    );

    let bad_signature = repository_car(&did, "3k7c4o5j7z2ac", 0x52, &[]);
    let (_, body) = import_repo(&endpoint, &access, &bad_signature);
    assert!(
        error_message(&body).contains("SignatureInvalid"),
        "wrong signing key must be rejected: {}",
        String::from_utf8_lossy(&body)
    );

    let older = repository_car(&did, "3k7c4o5j7z2aa", 0x51, &[]);
    let (_, body) = import_repo(&endpoint, &access, &older);
    assert!(
        error_message(&body).contains("RevisionOlder"),
        "an older revision must be rejected: {}",
        String::from_utf8_lossy(&body)
    );

    let (status, page) = list_missing_blobs(&endpoint, &access, "?limit=10");
    assert_eq!(status, 200);
    let missing = page["blobs"].as_array().expect("blobs");
    assert_eq!(missing.len(), 1, "the single referenced blob is missing");
    assert_eq!(
        missing[0]["cid"].as_str(),
        Some(blob_cid.as_str()),
        "missing blob is the referenced CID"
    );

    let (_, body_value) = list_missing_blobs(&endpoint, &access, "?cursor=not-a-cursor");
    assert!(
        body_value
            .get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|message| message.contains("CursorInvalid")),
        "an invalid cursor must be rejected: {body_value}"
    );

    let authorization = format!("Bearer {access}");
    let (status, _) = request(
        &endpoint,
        "POST",
        "/xrpc/com.atproto.repo.uploadBlob",
        &[
            ("authorization", &authorization),
            ("content-type", "application/octet-stream"),
        ],
        blob,
    );
    assert_eq!(status, 200);
    let (status, page) = list_missing_blobs(&endpoint, &access, "");
    assert_eq!(status, 200);
    assert!(
        page["blobs"].as_array().is_some_and(Vec::is_empty),
        "the uploaded blob must leave the inventory"
    );

    let (active_status, active_account) = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"active.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(active_status, 200);
    let active_did = Did::new(json_string(&active_account, "did")).expect("active DID");
    let active_access = json_string(&active_account, "accessJwt");
    let active_car = repository_car(&active_did, "3k7c4o5j7z2ab", 0x51, &[]);
    let (_, body) = import_repo(&endpoint, &active_access, &active_car);
    assert!(
        error_message(&body).contains("AccountNotInactive"),
        "an active account must reject repository import: {}",
        String::from_utf8_lossy(&body)
    );
}
