use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::resolver::{
    IdentityTransport, ResolutionEnvironment, ResolutionObservation, ResolvingIdentity,
};
use neco_atproto_identity::types::{DidDocument, SourceKind};
use neco_atproto_pds::account::{
    authorize_public_sync, authorize_repository_import, authorize_repository_write,
    AccountAvailability, AccountStatusPolicy,
};
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::hosting::{HostingActionNsid, HostingActionReceipt};
use neco_atproto_pds::plc_directory::PlcDirectoryPort;
use neco_atproto_pds::signing::{
    BoundRepositoryKey, PreparedRepositoryKey, RepositoryKeyPort, RepositoryPublicKey,
    RepositorySigningFailure,
};
use neco_atproto_pds::PdsBuilder;

fn exact_to_serde(value: &necoherence::exact_json::JsonValue) -> serde_json::Value {
    let encoded = necoherence::semantic_codegen_runtime::encode_json(value).expect("encode json");
    serde_json::from_str(&encoded).expect("decode serde json")
}

fn serde_to_exact(value: &serde_json::Value) -> necoherence::exact_json::JsonValue {
    necoherence::exact_json::parse_json_text(&value.to_string()).expect("parse exact json")
}

#[test]
fn account_availability_controls_standard_repository_operations() {
    let did = Did::new("did:plc:accountavailabilityfixture").expect("did");
    let endpoint = "https://pds.example";
    let cases = [
        (false, None, false, true, false),
        (false, Some("takendown"), false, false, false),
        (false, Some("suspended"), false, false, false),
        (false, Some("deleted"), false, false, false),
        (false, Some("deactivated"), false, true, false),
        (false, Some("desynchronized"), false, true, false),
        (false, Some("throttled"), false, false, false),
        (false, Some("future-status"), false, false, false),
        (true, None, true, false, true),
        (true, Some("takendown"), false, false, false),
        (true, Some("suspended"), false, false, false),
        (true, Some("deleted"), false, false, false),
        (true, Some("deactivated"), false, false, false),
        (true, Some("desynchronized"), false, false, false),
        (true, Some("throttled"), false, false, false),
        (true, Some("future-status"), false, false, false),
    ];
    let mut normalized = 0;
    let mut permission_checks = 0;
    for (active, status, expected_write, expected_import, expected_sync) in cases {
        let availability =
            AccountAvailability::from_wire(&did, endpoint, active, status, 7).expect("normalize");
        let encoded = serde_json::to_vec(&availability).expect("encode");
        let decoded: AccountAvailability = serde_json::from_slice(&encoded).expect("decode");
        assert_eq!(availability, decoded);
        assert_eq!(availability.is_available(), active);
        normalized += 1;

        assert_eq!(
            authorize_repository_write(&did, true, &availability, true, 3, "session-capability")
                .is_ok(),
            expected_write
        );
        permission_checks += 1;

        assert_eq!(
            authorize_repository_import(&availability, &did).is_ok(),
            expected_import
        );
        permission_checks += 1;

        assert_eq!(
            authorize_public_sync(&did, &availability, true, 3).is_ok(),
            expected_sync
        );
        permission_checks += 1;
    }
    assert_eq!(normalized, 16);
    assert_eq!(permission_checks, 48);
}

#[test]
fn account_availability_normalizes_wire_once_and_preserves_unknown_status() {
    let did = Did::new("did:plc:accountavailabilitypreserve").expect("did");
    let endpoint = "https://pds.example";

    let unknown =
        AccountAvailability::from_wire(&did, endpoint, false, Some("future-xyz"), 3).expect("wire");
    let status = unknown.status().expect("unknown status is present");
    assert_eq!(status.as_wire(), "future-xyz");
    assert_eq!(unknown.policy(), AccountStatusPolicy::UnknownDeny);

    let renormalized =
        AccountAvailability::from_wire(&did, endpoint, false, Some(status.as_wire()), 3)
            .expect("renormalize");
    assert_eq!(unknown, renormalized);

    let encoded = serde_json::to_vec(&unknown).expect("encode");
    let decoded: AccountAvailability = serde_json::from_slice(&encoded).expect("decode");
    assert_eq!(unknown, decoded);
    assert_eq!(decoded.status().expect("status").as_wire(), "future-xyz");
    assert_eq!(decoded.policy(), AccountStatusPolicy::UnknownDeny);

    let known =
        AccountAvailability::from_wire(&did, endpoint, false, Some("suspended"), 3).expect("known");
    assert_eq!(known.policy(), AccountStatusPolicy::Deny);
    let known_roundtrip: AccountAvailability =
        serde_json::from_slice(&serde_json::to_vec(&known).expect("encode")).expect("decode");
    assert_eq!(known, known_roundtrip);
}

#[derive(Clone)]
struct FixtureKeyPort {
    secret: Arc<Mutex<neco_secp::SecretKey>>,
    bound: Arc<Mutex<BTreeSet<String>>>,
}

impl FixtureKeyPort {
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

impl RepositoryKeyPort for FixtureKeyPort {
    fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
        PreparedRepositoryKey::from_port("account-lifecycle-prepared-v1", self.public())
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
struct FixturePlcDirectory {
    states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
    published: Arc<Mutex<BTreeMap<String, DidDocument>>>,
}

impl PlcDirectoryPort for FixturePlcDirectory {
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
        self.published
            .lock()
            .map_err(|_| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "pds_identity",
                    "services/pds/tests/account_lifecycle.rs",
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
struct FixtureResolver {
    observed: Arc<Mutex<BTreeMap<String, DidDocument>>>,
}

impl IdentityTransport for FixtureResolver {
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
                        "services/pds/tests/account_lifecycle.rs",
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
                    "services/pds/tests/account_lifecycle.rs",
                    "identity",
                    "Network",
                )
            })?
            .get(did.as_str())
            .cloned()
            .ok_or(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "pds_identity",
                "services/pds/tests/account_lifecycle.rs",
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
    neco_atproto_pds::persistent_state::PersistentStateStore,
) {
    spawn_with_delivery(directory, FixturePlcDirectory::default(), None)
}

fn spawn_with_delivery(
    directory: &Path,
    plc_directory: FixturePlcDirectory,
    delivery: Option<Arc<dyn neco_atproto_pds::EmailTokenDeliveryPort>>,
) -> (
    String,
    neco_atproto_pds::persistent_state::PersistentStateStore,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let endpoint = format!(
        "http://127.0.0.1:{}",
        listener.local_addr().expect("address").port()
    );
    let resolver = FixtureResolver {
        observed: plc_directory.published.clone(),
    };
    let mut builder = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([0x42; 32])
        .pds_endpoint(&endpoint)
        .plc_signer(Arc::new(
            PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
        ))
        .repository_key_port(Arc::new(FixtureKeyPort::new()))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            resolver,
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(plc_directory))
        .data_dir(directory);
    if let Some(delivery) = delivery {
        builder = builder.email_token_delivery(delivery);
    }
    let app = builder.build_file().expect("production PDS");
    let durable = app.persistent_state().expect("durable state");
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve")
    });
    (endpoint, durable)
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

fn get(endpoint: &str, nsid: &str, bearer: &str) -> (u16, Vec<u8>) {
    let authorization = format!("Bearer {bearer}");
    request(
        endpoint,
        "GET",
        &format!("/xrpc/{nsid}"),
        &[("authorization", &authorization)],
        &[],
    )
}

fn json_field(bytes: &[u8], name: &str) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .expect("JSON")
        .get(name)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("{name} is absent"))
        .to_owned()
}

fn persisted_receipts(
    durable: &neco_atproto_pds::persistent_state::PersistentStateStore,
) -> Vec<serde_json::Value> {
    durable
        .metadata()
        .list_kv(neco_atproto_pds::storage_ports::TABLE_HOSTING_ACTION_RECEIPTS)
        .expect("hosting receipts")
        .into_iter()
        .map(|(identity, bytes)| {
            let receipt: serde_json::Value = serde_json::from_slice(&bytes).expect("receipt JSON");
            assert_eq!(
                receipt
                    .get("action_identity")
                    .and_then(serde_json::Value::as_str),
                Some(identity.as_str()),
                "receipt map key is its action Identity"
            );
            receipt
        })
        .collect()
}

fn alternate_nsid(value: &str) -> &'static str {
    if value == "CheckAccountStatus" {
        "ListMissingBlobs"
    } else {
        "CheckAccountStatus"
    }
}

fn reuse_and_structure_detections(receipt: &serde_json::Value) -> (usize, usize) {
    let mutate = |field: &str, value: serde_json::Value| {
        let mut copy = receipt.clone();
        copy.as_object_mut()
            .expect("receipt object")
            .insert(field.to_owned(), value);
        match serde_json::from_value::<HostingActionReceipt>(copy) {
            Ok(receipt) => receipt.validate().is_err(),
            Err(_) => true,
        }
    };
    let current_nsid = receipt["nsid"].as_str().expect("nsid");
    let current_subject = receipt["auth_subject"].clone();
    let mutated_subject = if current_subject.is_null() {
        serde_json::json!("did:plc:injectedsubject")
    } else {
        serde_json::json!("did:plc:othersubject")
    };
    let reuse = [
        mutate("nsid", serde_json::json!(alternate_nsid(current_nsid))),
        mutate("auth_subject", mutated_subject),
        mutate(
            "input_digest",
            serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000"),
        ),
        mutate(
            "did_observation_version",
            serde_json::json!(receipt["did_observation_version"].as_u64().unwrap_or(0) + 1),
        ),
        mutate(
            "prev_state_identity",
            serde_json::json!("1111111111111111111111111111111111111111111111111111111111111111"),
        ),
    ]
    .into_iter()
    .filter(|detected| *detected)
    .count();

    let structure = [
        "migrationPlan",
        "rollbackPoint",
        "activeWriterSelection",
        "proofAdoption",
    ]
    .into_iter()
    .filter(|field| {
        let mut copy = receipt.clone();
        copy.as_object_mut()
            .expect("receipt object")
            .insert((*field).to_owned(), serde_json::json!({ "injected": true }));
        serde_json::from_value::<HostingActionReceipt>(copy).is_err()
    })
    .count();
    (reuse, structure)
}

#[test]
fn hosting_actions_bind_receipts_through_routes_and_reject_reuse() {
    let directory = tempfile::tempdir().expect("data directory");
    let (endpoint, durable) = spawn(directory.path());

    let (status, account) = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"lifecycle.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(
        status,
        200,
        "create account: {}",
        String::from_utf8_lossy(&account)
    );
    let did = json_field(&account, "did");
    let access = json_field(&account, "accessJwt");

    let (status, _) = post_json(
        &endpoint,
        "com.atproto.server.reserveSigningKey",
        None,
        &format!(r#"{{"did":"{did}"}}"#),
    );
    assert_eq!(status, 200, "reserveSigningKey");

    assert_eq!(
        get(
            &endpoint,
            "com.atproto.identity.getRecommendedDidCredentials",
            &access
        )
        .0,
        200,
        "getRecommendedDidCredentials"
    );
    assert_eq!(
        post_json(
            &endpoint,
            "com.atproto.identity.requestPlcOperationSignature",
            Some(&access),
            "",
        )
        .0,
        400,
        "requestPlcOperationSignature"
    );
    assert_eq!(
        post_json(
            &endpoint,
            "com.atproto.identity.signPlcOperation",
            Some(&access),
            r#"{"operation":{"rotationKeys":["did:key:zRotation"]}}"#,
        )
        .0,
        400,
        "signPlcOperation"
    );
    let (status, body) = post_json(
        &endpoint,
        "com.atproto.identity.submitPlcOperation",
        Some(&access),
        r#"{"operation":{"prev":"bafy-update","sig":"signature","rotationKeys":["did:key:zRotation"]}}"#,
    );
    assert_eq!(status, 400, "non-genesis submitPlcOperation");
    let failure: serde_json::Value = serde_json::from_slice(&body).expect("submission failure");
    assert!(failure["message"]
        .as_str()
        .expect("failure message")
        .contains("Invalid operation"));
    let _ = get(&endpoint, "com.atproto.server.checkAccountStatus", &access);

    assert_eq!(
        post_json(
            &endpoint,
            "com.atproto.server.deactivateAccount",
            Some(&access),
            "{}"
        )
        .0,
        200
    );
    let _ = request(
        &endpoint,
        "POST",
        "/xrpc/com.atproto.repo.importRepo",
        &[
            ("authorization", &format!("Bearer {access}")),
            ("content-type", "application/vnd.ipld.car"),
        ],
        b"not-a-valid-car",
    );
    let _ = get(&endpoint, "com.atproto.repo.listMissingBlobs", &access);
    let _ = request(
        &endpoint,
        "POST",
        "/xrpc/com.atproto.repo.uploadBlob",
        &[
            ("authorization", &format!("Bearer {access}")),
            ("content-type", "application/octet-stream"),
        ],
        b"blob-bytes",
    );
    let _ = post_json(
        &endpoint,
        "com.atproto.server.activateAccount",
        Some(&access),
        "",
    );

    let receipts = persisted_receipts(&durable);
    let bound: BTreeSet<String> = receipts
        .iter()
        .map(|receipt| receipt["nsid"].as_str().expect("nsid").to_owned())
        .collect();
    let expected: BTreeSet<String> = HostingActionNsid::ALL
        .iter()
        .map(|nsid| format!("{nsid:?}"))
        .collect();
    let missing: Vec<_> = expected.difference(&bound).collect();
    assert_eq!(
        bound, expected,
        "every route bound one hosting-action receipt; missing = {missing:?}"
    );

    let mut zero_detection_controls = 0;
    let mut state_preserving = 0;
    for receipt in &receipts {
        let typed: HostingActionReceipt =
            serde_json::from_value(receipt.clone()).expect("typed receipt");
        typed
            .validate()
            .expect("persisted receipt is self-consistent");
        zero_detection_controls += 1;
        if typed.is_state_preserving() {
            state_preserving += 1;
        }

        let (reuse, structure) = reuse_and_structure_detections(receipt);
        assert_eq!(
            reuse, 5,
            "every bound-field mutation is rejected: {receipt}"
        );
        assert_eq!(
            structure, 4,
            "orchestration field injection is rejected: {receipt}"
        );
    }
    assert_eq!(zero_detection_controls, 12);
    assert!(
        state_preserving >= 4,
        "state-preserving actions record equal prior and result state"
    );
}

type CapturedEmailToken = (
    neco_atproto_pds::EmailTokenPurpose,
    String,
    String,
    String,
    u64,
);

#[derive(Default)]
struct CapturingEmailTokens {
    tokens: Mutex<Vec<CapturedEmailToken>>,
    fail_delivery: bool,
}

impl neco_atproto_pds::EmailTokenDeliveryPort for CapturingEmailTokens {
    fn deliver(
        &self,
        purpose: neco_atproto_pds::EmailTokenPurpose,
        did: &Did,
        email: &str,
        token: &str,
        expires_at: u64,
    ) -> Result<(), String> {
        if self.fail_delivery {
            return Err("IdentityFailure { kind: Network, private delivery detail }".to_owned());
        }
        self.tokens.lock().expect("email tokens").push((
            purpose,
            did.as_str().to_owned(),
            email.to_owned(),
            token.to_owned(),
            expires_at,
        ));
        Ok(())
    }
}

fn assert_invalid_response(response: (u16, Vec<u8>), message: &str) {
    assert_eq!(response.0, 400, "{}", String::from_utf8_lossy(&response.1));
    let body: serde_json::Value = serde_json::from_slice(&response.1).unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    assert_eq!(body["message"], message);
}

fn email_plc_token(endpoint: &str, access: &str, delivery: &CapturingEmailTokens) -> String {
    let response = post_json(
        endpoint,
        "com.atproto.identity.requestPlcOperationSignature",
        Some(access),
        "",
    );
    assert_eq!(response.0, 200, "{}", String::from_utf8_lossy(&response.1));
    delivery.tokens.lock().unwrap().last().unwrap().3.clone()
}

fn sign_update_fields(
    endpoint: &str,
    access: &str,
    delivery: &CapturingEmailTokens,
    mut fields: serde_json::Value,
) -> serde_json::Value {
    fields["token"] = serde_json::json!(email_plc_token(endpoint, access, delivery));
    let response = post_json(
        endpoint,
        "com.atproto.identity.signPlcOperation",
        Some(access),
        &fields.to_string(),
    );
    assert_eq!(response.0, 200, "{}", String::from_utf8_lossy(&response.1));
    serde_json::from_slice::<serde_json::Value>(&response.1).unwrap()["operation"].clone()
}

#[test]
fn plc_email_token_signing_submission_and_identity_event_follow_current_state() {
    let data = tempfile::tempdir().unwrap();
    let directory = FixturePlcDirectory::default();
    let delivery = Arc::new(CapturingEmailTokens::default());
    let (endpoint, durable) =
        spawn_with_delivery(data.path(), directory.clone(), Some(delivery.clone()));
    let created = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"plc-update.test","email":"plc@example.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(created.0, 200, "{}", String::from_utf8_lossy(&created.1));
    let did = Did::new(json_field(&created.1, "did")).unwrap();
    let access = json_field(&created.1, "accessJwt");
    let previous = directory.current_state(&did).unwrap();
    let recommended = get(
        &endpoint,
        "com.atproto.identity.getRecommendedDidCredentials",
        &access,
    );
    assert_eq!(
        recommended.0,
        200,
        "{}",
        String::from_utf8_lossy(&recommended.1)
    );
    let recommended: serde_json::Value = serde_json::from_slice(&recommended.1).unwrap();
    let rotation_key = PdsSigningKey::from_bytes([0x42; 32])
        .unwrap()
        .did_key()
        .to_owned();
    let signing_key =
        exact_to_serde(previous.operation().raw())["verificationMethods"]["atproto"].clone();
    assert_ne!(signing_key, serde_json::json!(rotation_key));
    assert_eq!(
        recommended,
        serde_json::json!({
            "rotationKeys":[rotation_key],
            "alsoKnownAs":["at://plc-update.test"],
            "verificationMethods":{"atproto":signing_key},
            "services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":endpoint}}
        })
    );
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.signPlcOperation",
            Some(&access),
            "{}",
        ),
        "email confirmation token required to sign PLC operations",
    );
    let token = email_plc_token(&endpoint, &access, &delivery);
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.signPlcOperation",
            Some(&access),
            r#"{"token":"incorrect"}"#,
        ),
        "Token is invalid",
    );
    let delivered = delivery.tokens.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        delivered.0,
        neco_atproto_pds::EmailTokenPurpose::PlcOperation
    );
    assert_eq!(delivered.1, did.as_str());
    assert_eq!(delivered.2, "plc@example.test");
    assert!(delivered.4 > 0);
    let response = post_json(&endpoint, "com.atproto.identity.signPlcOperation", Some(&access),
        &serde_json::json!({"token":token,"alsoKnownAs":["at://plc-update.test","https://example.test/new-alias"]}).to_string());
    assert_eq!(response.0, 200, "{}", String::from_utf8_lossy(&response.1));
    let operation =
        serde_json::from_slice::<serde_json::Value>(&response.1).unwrap()["operation"].clone();
    assert_eq!(operation["prev"], previous.cid().as_str());
    let verified = SignedPlcOperation::decode_update(
        serde_to_exact(&operation),
        &previous,
        "signed route response",
    )
    .unwrap();
    assert_eq!(verified.signer_index(), 0);
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.signPlcOperation",
            Some(&access),
            &serde_json::json!({"token":token}).to_string(),
        ),
        "Token is invalid",
    );
    let invalid_token = email_plc_token(&endpoint, &access, &delivery);
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.signPlcOperation",
            Some(&access),
            &serde_json::json!({"token":invalid_token,"rotationKeys":["did:key:invalid"]})
                .to_string(),
        ),
        "Invalid operation",
    );
    let mut malformed = operation.clone();
    malformed["rotationKeys"] = serde_json::json!(["did:key:invalid"]);
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.submitPlcOperation",
            Some(&access),
            &serde_json::json!({"operation":malformed}).to_string(),
        ),
        "Invalid operation",
    );
    let other = PdsSigningKey::from_bytes([0x43; 32]).unwrap();
    let violations = [
        (
            serde_json::json!({"rotationKeys":[other.did_key()]}),
            "Rotation keys do not include server's rotation key",
        ),
        (
            serde_json::json!({"services":{"atproto_pds":{"type":"Other","endpoint":endpoint}}}),
            "Incorrect type on atproto_pds service",
        ),
        (
            serde_json::json!({"services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://other.example"}}}),
            "Incorrect endpoint on atproto_pds service",
        ),
        (
            serde_json::json!({"verificationMethods":{"atproto":other.did_key()}}),
            "Incorrect signing key",
        ),
        (
            serde_json::json!({"alsoKnownAs":["at://other.test"]}),
            "Incorrect handle in alsoKnownAs",
        ),
    ];
    for (fields, message) in violations {
        let rejected = sign_update_fields(&endpoint, &access, &delivery, fields);
        assert_invalid_response(
            post_json(
                &endpoint,
                "com.atproto.identity.submitPlcOperation",
                Some(&access),
                &serde_json::json!({"operation":rejected}).to_string(),
            ),
            message,
        );
        assert_eq!(directory.current_state(&did).unwrap().cid(), previous.cid());
    }
    let submitted = post_json(
        &endpoint,
        "com.atproto.identity.submitPlcOperation",
        Some(&access),
        &serde_json::json!({"operation":operation}).to_string(),
    );
    assert_eq!(
        submitted.0,
        200,
        "{}",
        String::from_utf8_lossy(&submitted.1)
    );
    assert_eq!(directory.current_state(&did).unwrap().cid(), verified.cid());
    let mut resolver = FixtureResolver {
        observed: directory.published.clone(),
    };
    let document = resolver.resolve_did(&did).unwrap();
    let document: serde_json::Value = serde_json::from_slice(document.raw()).unwrap();
    assert_eq!(document["alsoKnownAs"][1], "https://example.test/new-alias");
    let events = durable.all_events().unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.kind(), "#identity");
    let stale = post_json(
        &endpoint,
        "com.atproto.identity.submitPlcOperation",
        Some(&access),
        &serde_json::json!({"operation":operation}).to_string(),
    );
    assert_invalid_response(stale, "Invalid operation");
    assert_eq!(directory.current_state(&did).unwrap().cid(), verified.cid());
    let recommended_operation =
        sign_update_fields(&endpoint, &access, &delivery, recommended.clone());
    for field in [
        "rotationKeys",
        "alsoKnownAs",
        "verificationMethods",
        "services",
    ] {
        assert_eq!(recommended_operation[field], recommended[field]);
    }
    let submitted = post_json(
        &endpoint,
        "com.atproto.identity.submitPlcOperation",
        Some(&access),
        &serde_json::json!({"operation":recommended_operation}).to_string(),
    );
    assert_eq!(
        submitted.0,
        200,
        "{}",
        String::from_utf8_lossy(&submitted.1)
    );
    assert_eq!(
        exact_to_serde(directory.current_state(&did).unwrap().operation().raw()),
        recommended_operation
    );
}

#[test]
fn identity_delivery_failures_expose_conditions_and_keep_causes_private() {
    let data = tempfile::tempdir().unwrap();
    let delivery = Arc::new(CapturingEmailTokens {
        fail_delivery: true,
        ..Default::default()
    });
    let (endpoint, _durable) =
        spawn_with_delivery(data.path(), FixturePlcDirectory::default(), Some(delivery));
    let created = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"plc-delivery-failure.test","email":"plc@example.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(created.0, 200, "{}", String::from_utf8_lossy(&created.1));
    let access = json_field(&created.1, "accessJwt");
    assert_invalid_response(
        post_json(
            &endpoint,
            "com.atproto.identity.requestPlcOperationSignature",
            Some(&access),
            "",
        ),
        "PLC operation token delivery failed",
    );
}

#[derive(Clone)]
struct RecoveryPlcDirectory {
    directory: FixturePlcDirectory,
    path: std::path::PathBuf,
    operations: Arc<Mutex<BTreeMap<String, Vec<serde_json::Value>>>>,
    crash_point: Option<String>,
}

impl RecoveryPlcDirectory {
    fn open(path: std::path::PathBuf, crash_point: Option<String>) -> Self {
        let operations: BTreeMap<String, Vec<serde_json::Value>> = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => panic!("directory file: {error}"),
        };
        let directory = FixturePlcDirectory::default();
        for (did, entries) in &operations {
            let mut state: Option<VerifiedPlcState> = None;
            for raw in entries {
                let operation = match &state {
                    Some(previous) => SignedPlcOperation::decode_update(
                        serde_to_exact(raw),
                        previous,
                        "recovery directory",
                    ),
                    None => SignedPlcOperation::decode_genesis(
                        serde_to_exact(raw),
                        "recovery directory",
                    ),
                }
                .unwrap();
                state = Some(
                    match state {
                        Some(previous) => previous.apply(&operation),
                        None => VerifiedPlcState::from_genesis(&operation),
                    }
                    .unwrap(),
                );
            }
            let state = state.unwrap();
            assert_eq!(state.did().as_str(), did);
            directory
                .published
                .lock()
                .unwrap()
                .insert(did.clone(), state.document().unwrap());
            directory.states.lock().unwrap().insert(did.clone(), state);
        }
        Self {
            directory,
            path,
            operations: Arc::new(Mutex::new(operations)),
            crash_point,
        }
    }
}

impl PlcDirectoryPort for RecoveryPlcDirectory {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        let update = operation.genesis_did().is_none();
        if update && self.crash_point.as_deref() == Some("before_send") {
            std::process::exit(86);
        }
        let receipt = self.directory.submit_operation(did, operation)?;
        let mut operations = self.operations.lock().unwrap();
        operations
            .entry(did.as_str().to_owned())
            .or_default()
            .push(exact_to_serde(operation.raw()));
        std::fs::write(&self.path, serde_json::to_vec(&*operations).unwrap()).unwrap();
        if update && self.crash_point.as_deref() == Some("after_send") {
            std::process::exit(86);
        }
        Ok(receipt)
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        self.directory.current_state(did)
    }

    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
        self.directory.audit_cids(did)
    }
}

#[allow(clippy::result_large_err)]
fn recovery_app(
    data: &Path,
    endpoint: &str,
    directory: &RecoveryPlcDirectory,
) -> Result<neco_atproto_pds::PdsApp, neco_atproto_pds::PdsError> {
    let resolver = FixtureResolver {
        observed: directory.directory.published.clone(),
    };
    PdsBuilder::new(Did::new("did:web:localhost").unwrap())
        .jwt_secret([0x42; 32])
        .pds_endpoint(endpoint)
        .plc_signer(Arc::new(PdsSigningKey::from_bytes([0x42; 32]).unwrap()))
        .repository_key_port(Arc::new(
            neco_atproto_pds::signing::FileRepositoryKeyPort::open(data.join("repository-keys"))
                .unwrap(),
        ))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            resolver,
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(directory.clone()))
        .data_dir(data)
        .enable_firehose()
        .build_file()
}

struct RecoverySnapshot {
    pending_plc_updates:
        std::collections::BTreeMap<String, neco_atproto_pds::persistent_state::PendingPlcUpdate>,
    did_document_receipts: std::collections::BTreeMap<String, Vec<u8>>,
    events: Vec<neco_atproto_pds::persistent_state::DurableEvent>,
}

fn recovery_snapshot(
    store: &neco_atproto_pds::persistent_state::PersistentStateStore,
) -> RecoverySnapshot {
    RecoverySnapshot {
        pending_plc_updates: store.all_pending_plc_updates().unwrap(),
        did_document_receipts: store.all_did_document_receipts().unwrap(),
        events: store.all_events().unwrap(),
    }
}

fn recovery_state(data: &Path) -> RecoverySnapshot {
    let store = neco_atproto_pds::persistent_state::PersistentStateStore::open(data).unwrap();
    recovery_snapshot(&store)
}

fn run_plc_crash_child(data: &Path, point: &str) {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "plc_update_crash_child", "--nocapture"])
        .env("B3_PLC_CRASH_CHILD_DIR", data)
        .env("B3_PLC_CRASH_POINT", point)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(86));
}

#[test]
fn plc_update_crash_child() {
    let Some(data) = std::env::var_os("B3_PLC_CRASH_CHILD_DIR") else {
        return;
    };
    let data = std::path::PathBuf::from(data);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    std::fs::write(data.join("endpoint"), &endpoint).unwrap();
    let directory = RecoveryPlcDirectory::open(
        data.join("external-plc.json"),
        Some(std::env::var("B3_PLC_CRASH_POINT").unwrap()),
    );
    let app = recovery_app(&data, &endpoint, &directory).unwrap();
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .unwrap()
    });
    let created = post_json(
        &endpoint,
        "com.atproto.server.createAccount",
        None,
        r#"{"handle":"plc-recovery.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(created.0, 200, "{}", String::from_utf8_lossy(&created.1));
    let did = Did::new(json_field(&created.1, "did")).unwrap();
    let access = json_field(&created.1, "accessJwt");
    let previous = directory.current_state(&did).unwrap();
    let signer = PdsSigningKey::from_bytes([0x42; 32]).unwrap();
    let operation = neco_atproto_identity::plc::PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .verification_method(
            "atproto",
            exact_to_serde(previous.operation().raw())["verificationMethods"]["atproto"]
                .as_str()
                .unwrap(),
        )
        .also_known_as("at://plc-recovery.test")
        .also_known_as("https://example.test/recovered")
        .pds_endpoint(&endpoint)
        .build_update(&previous)
        .unwrap()
        .sign_update(&signer, &previous)
        .unwrap();
    let _ = post_json(
        &endpoint,
        "com.atproto.identity.submitPlcOperation",
        Some(&access),
        &serde_json::json!({"operation":exact_to_serde(operation.raw())}).to_string(),
    );
    panic!("PLC update interruption was not reached");
}

#[test]
fn interrupted_plc_updates_reconcile_directory_before_startup_authority_checks() {
    for point in ["before_send", "after_send"] {
        let data = tempfile::tempdir().unwrap();
        run_plc_crash_child(data.path(), point);
        let before = recovery_state(data.path());
        assert_eq!(before.pending_plc_updates.len(), 1);
        let pending = before.pending_plc_updates.values().next().unwrap();
        let did = Did::new(&pending.did).unwrap();
        let directory = RecoveryPlcDirectory::open(data.path().join("external-plc.json"), None);
        let current = directory.current_state(&did).unwrap();
        assert_eq!(
            current.cid().as_str(),
            if point == "after_send" {
                pending.cid.as_str()
            } else {
                pending.previous_cid.as_str()
            }
        );
        let endpoint = std::fs::read_to_string(data.path().join("endpoint")).unwrap();
        let app = recovery_app(data.path(), &endpoint, &directory).unwrap();
        let after = recovery_snapshot(&app.persistent_state().unwrap());
        assert!(after.pending_plc_updates.is_empty());
        let authority: serde_json::Value =
            serde_json::from_slice(&after.did_document_receipts[did.as_str()]).unwrap();
        let document = current.document().unwrap();
        let revision = neco_cid::Cid::compute(
            neco_cid::Codec::Raw,
            &serde_json::to_vec(&exact_to_serde(document.raw())).unwrap(),
        )
        .expect("CID")
        .to_multibase(neco_cid::Base::Base32Lower);
        assert_eq!(authority["documentRevision"], revision);
        assert_eq!(authority["documentCid"], revision);
        if point == "after_send" {
            assert_eq!(after.events.len(), before.events.len() + 1);
            let event = after.events.last().unwrap();
            assert_eq!(event.kind(), "#identity");
            assert_eq!(event.subject_revision(), revision);
            assert_ne!(after.did_document_receipts, before.did_document_receipts);
        } else {
            assert_eq!(after.events, before.events);
            assert_eq!(after.did_document_receipts, before.did_document_receipts);
        }
        drop(app);
        let reopened = recovery_app(data.path(), &endpoint, &directory).unwrap();
        assert_eq!(
            recovery_snapshot(&reopened.persistent_state().unwrap()).events,
            after.events
        );
    }
}

#[test]
fn interrupted_plc_update_rejects_an_unexpected_directory_cid_with_typed_cause() {
    let data = tempfile::tempdir().unwrap();
    run_plc_crash_child(data.path(), "after_send");
    let before = recovery_state(data.path());
    let pending = before.pending_plc_updates.values().next().unwrap();
    let did = Did::new(&pending.did).unwrap();
    let directory = RecoveryPlcDirectory::open(data.path().join("external-plc.json"), None);
    let current = directory.current_state(&did).unwrap();
    let mut raw = exact_to_serde(current.operation().raw());
    raw.as_object_mut().unwrap().remove("sig");
    raw["prev"] = serde_json::json!(current.cid().as_str());
    raw["alsoKnownAs"] = serde_json::json!([
        "at://plc-recovery.test",
        "https://example.test/another-update"
    ]);
    let signer = PdsSigningKey::from_bytes([0x42; 32]).unwrap();
    let next = neco_atproto_identity::plc::UnsignedPlcOperation::new(
        serde_to_exact(&raw),
        "external update",
    )
    .unwrap()
    .sign_update(&signer, &current)
    .unwrap();
    directory.submit_operation(&did, &next).unwrap();
    let endpoint = std::fs::read_to_string(data.path().join("endpoint")).unwrap();
    let error = match recovery_app(data.path(), &endpoint, &directory) {
        Err(error) => error,
        Ok(_) => panic!("unexpected directory CID must fail"),
    };
    assert!(error.to_string().contains(did.as_str()));
    assert!(error.to_string().contains("unexpected directory CID"));
    assert!(error.to_string().contains(next.cid().as_str()));
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    let mut typed = None;
    while let Some(cause) = source {
        if let Some(failure) = cause.downcast_ref::<neco_atproto_pds::PlcUpdateRecoveryFailure>() {
            typed = Some(failure);
            break;
        }
        source = cause.source();
    }
    assert_eq!(typed.unwrap().did(), did.as_str());
    assert_eq!(
        recovery_state(data.path()).pending_plc_updates,
        before.pending_plc_updates
    );
}
