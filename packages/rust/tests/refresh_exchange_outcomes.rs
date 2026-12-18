// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
        store::{NonceKey, PendingKey},
        DpopNonce, OAuthExecutionControl, OAuthHttpClient, OAuthNetwork, OAuthSessionStore,
        OAuthStoreFailure, OAuthStoredBytes,
    },
    refresh_exchange::{
        exchange_delete_session, exchange_refresh_session, ChallengeObservation, ExchangeOperation,
        ExchangeReport, ExchangeTransport, NotSentCause, NotSentFailure, OAuthErrorName,
        RefreshExchange, Rejection, UnknownCause, UnknownFailure,
    },
    AtprotoClient, Client, ExecutionPolicy, RouteRole, RouteSelection,
};
use neco_atproto_core::Did;
use neco_atproto_identity::{
    fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
    ResolutionObservation, ResolvingIdentity, SourceKind,
};
use neco_atproto_xrpc::{CausalIdentity, ExecutionFailure, OperationExecution};
use necoherence::network_effect::{
    network_state_of, AdapterObservation, AttemptChain, AttemptDisposition, AttemptIdentity,
    AttemptInput, AttemptRecord, DeliveredObservation, EffectStatus, HostConfiguration,
    HostFailure, HostStage, HttpWireInstruction, NetworkHostFailure, NetworkOutcome,
    NetworkTerminal, RawHeaderField, RawHttpResponse, UnknownEffectReason,
};
use necoherence::request_progression::{ExecutionHandle, RequestIdentity};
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

type TransportResponder = Box<dyn FnMut(usize, &HttpWireInstruction) -> OperationExecution>;

struct InjectedTransport {
    endpoint: String,
    sends: usize,
    response: TransportResponder,
}

impl InjectedTransport {
    fn new(
        endpoint: &str,
        response: impl FnMut(usize, &HttpWireInstruction) -> OperationExecution + 'static,
    ) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            sends: 0,
            response: Box::new(response),
        }
    }
}

impl ExchangeTransport for InjectedTransport {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn execute_exchange(
        &mut self,
        _operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        let index = self.sends;
        let result = (self.response)(index, &instruction);
        if result.causal_identity.handle.is_some() {
            self.sends += 1;
        }
        Ok(result)
    }
}

fn make_execution(
    instruction: &HttpWireInstruction,
    handle: Option<&str>,
    outcome: NetworkOutcome,
) -> OperationExecution {
    let attempt = AttemptIdentity {
        logical: RequestIdentity {
            kind: "com.atproto.server.refreshSession".into(),
            provenance: "test".into(),
            revision: 0u8.into(),
        },
        ordinal: 0u8.into(),
    };
    let input = Arc::new(AttemptInput {
        attempt: attempt.clone(),
        instruction: instruction.clone(),
        deadline: None,
        configuration: HostConfiguration {
            request_body_limit: 65536u64.into(),
            response_body_limit: 65536u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    });
    let exec_handle = handle.map(|v| ExecutionHandle { value: v.into() });
    let effect = EffectStatus::Unknown {
        reason: UnknownEffectReason::HostFailure,
    };
    let terminal = NetworkTerminal {
        outcome: outcome.clone(),
        effect: effect.clone(),
    };
    let first_delivery = exec_handle.clone().map(|h| DeliveredObservation {
        delivery: 0u8.into(),
        observation: match outcome {
            NetworkOutcome::Response {
                response,
                provenance,
            } => AdapterObservation::ResponseObservation {
                attempt: attempt.clone(),
                handle: h,
                source_sequence: None,
                response,
                provenance,
                effect,
            },
            NetworkOutcome::Failed { failure } => AdapterObservation::FailureObservation {
                attempt: attempt.clone(),
                handle: h,
                source_sequence: None,
                failure,
                effect,
            },
            NetworkOutcome::Cancelled => AdapterObservation::CancellationObservation {
                attempt: attempt.clone(),
                handle: h,
                source_sequence: None,
                effect,
            },
            NetworkOutcome::DeadlineExceeded {
                deadline,
                observed_at,
            } => AdapterObservation::DeadlineObservation {
                attempt: attempt.clone(),
                handle: h,
                source_sequence: None,
                deadline,
                observed_at,
                effect,
            },
        },
    });
    let state = network_state_of(vec![AttemptRecord {
        input,
        chain: AttemptChain::Root,
        disposition: AttemptDisposition::Settled {
            handle: exec_handle.clone(),
            terminal: terminal.clone(),
        },
        first_delivery,
        late: Vec::new(),
    }])
    .unwrap();
    OperationExecution {
        state,
        terminal,
        ledger_record_count: 1,
        issued_command_count: 1,
        causal_identity: CausalIdentity {
            attempt,
            instruction_digest: "00".into(),
            handle: exec_handle,
        },
    }
}

fn bearer_session(endpoint: &str, refresh: Option<&str>) -> StoredSession {
    StoredSession::bearer(
        Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
        neco_atproto::HttpUrl::parse(endpoint).unwrap(),
        "access-secret-token".into(),
        refresh.map(str::to_owned),
    )
    .unwrap()
}

struct LocalReply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: String,
}

fn start_local_server(
    replies: Vec<LocalReply>,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let observed = Arc::clone(&requests);
    let handle = thread::spawn(move || {
        for LocalReply {
            status,
            headers,
            body,
        } in replies
        {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..end]);
                    let len = head
                        .lines()
                        .find_map(|line| {
                            line.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if raw.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            observed
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&raw).into_owned());
            let mut wire = format!(
                "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                wire.push_str(&format!("{k}: {v}\r\n"));
            }
            wire.push_str("\r\n");
            wire.push_str(&body);
            stream.write_all(wire.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });
    (endpoint, requests, handle)
}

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

#[test]
fn connect_before_send() {
    let policy = ExecutionPolicy::new().unwrap();
    let endpoint = "https://pds.example";
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(endpoint, Some("refresh-secret-token"));
    let mut transport = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            None,
            NetworkOutcome::Failed {
                failure: NetworkHostFailure {
                    attempt: AttemptIdentity {
                        logical: RequestIdentity {
                            kind: "com.atproto.server.refreshSession".into(),
                            provenance: "test".into(),
                            revision: 0u8.into(),
                        },
                        ordinal: 0u8.into(),
                    },
                    stage: HostStage::Start,
                    configuration: HostConfiguration {
                        request_body_limit: 65536u64.into(),
                        response_body_limit: 65536u64.into(),
                        cancellation: None,
                        monotonic_clock: None,
                    },
                    cause: HostFailure::ExecutionStartFailed,
                },
            },
        )
    });
    let outcome = exchange_refresh_session(&policy, &route, &mut transport, &session);
    assert_eq!(
        outcome.map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::ExecutionStartFailed,
        })
    );
    assert_eq!(transport.sends, 0);

    let missing_session = bearer_session(endpoint, None);
    let outcome = exchange_delete_session(&policy, &route, &mut transport, &missing_session);
    assert_eq!(
        outcome,
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::DeleteSession,
            cause: NotSentCause::MissingCredential,
        })
    );
    assert_eq!(transport.sends, 0);
}

#[test]
fn failure_after_send() {
    let policy = ExecutionPolicy::new().unwrap();
    let endpoint = "https://pds.example";
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(endpoint, Some("refresh-secret-token"));
    let mut transport = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            Some("rust-network-1"),
            NetworkOutcome::Failed {
                failure: NetworkHostFailure {
                    attempt: AttemptIdentity {
                        logical: RequestIdentity {
                            kind: "com.atproto.server.refreshSession".into(),
                            provenance: "test".into(),
                            revision: 0u8.into(),
                        },
                        ordinal: 0u8.into(),
                    },
                    stage: HostStage::ResponseHeaders,
                    configuration: HostConfiguration {
                        request_body_limit: 65536u64.into(),
                        response_body_limit: 65536u64.into(),
                        cancellation: None,
                        monotonic_clock: None,
                    },
                    cause: HostFailure::ResponseHeadersFailed,
                },
            },
        )
    });
    let outcome = exchange_refresh_session(&policy, &route, &mut transport, &session);
    assert_eq!(
        outcome.map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::TransportFailed,
        })
    );
    assert_eq!(transport.sends, 1);
}

#[test]
fn non_4xx() {
    let policy = ExecutionPolicy::new().unwrap();
    let endpoint = "https://pds.example";
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(endpoint, Some("refresh-secret-token"));
    let mut transport = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            Some("rust-network-1"),
            NetworkOutcome::Response {
                response: RawHttpResponse {
                    status: 400u16.into(),
                    headers: vec![RawHeaderField {
                        name: "content-type".into(),
                        value: b"application/json".to_vec(),
                    }],
                    body: br#"{"error":"ExpiredToken","message":"expired"}"#.to_vec(),
                },
                provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
            },
        )
    });
    let outcome = exchange_refresh_session(&policy, &route, &mut transport, &session);
    assert_eq!(
        outcome.map(|_| ()),
        RefreshExchange::Rejected(Rejection {
            status: 400,
            error: Some(OAuthErrorName::ExpiredToken),
        })
    );
    assert_eq!(transport.sends, 1);

    let mut non_4xx_302 = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            Some("rust-network-2"),
            NetworkOutcome::Response {
                response: RawHttpResponse {
                    status: 302u16.into(),
                    headers: vec![],
                    body: Vec::new(),
                },
                provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
            },
        )
    });
    let redirect = exchange_delete_session(&policy, &route, &mut non_4xx_302, &session);
    assert_eq!(
        redirect,
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::DeleteSession,
            cause: UnknownCause::UnexpectedStatus(302),
        })
    );
    assert_eq!(non_4xx_302.sends, 1);
}

#[test]
fn accepted() {
    let policy = ExecutionPolicy::new().unwrap();
    let endpoint = "https://pds.example";
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(endpoint, Some("refresh-secret-token"));
    let mut transport = InjectedTransport::new(endpoint, |_, instruction| {
        assert!(instruction
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("authorization")
                && h.value == b"Bearer refresh-secret-token"));
        make_execution(
            instruction,
            Some("rust-network-1"),
            NetworkOutcome::Response {
                response: RawHttpResponse {
                    status: 200u16.into(),
                    headers: vec![RawHeaderField {
                        name: "content-type".into(),
                        value: b"application/json".to_vec(),
                    }],
                    body: br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"new-access","refreshJwt":"new-refresh"}"#.to_vec(),
                },
                provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
            },
        )
    });
    let outcome = exchange_refresh_session(&policy, &route, &mut transport, &session);
    assert!(matches!(outcome, RefreshExchange::Accepted(_)));
    assert_eq!(transport.sends, 1);

    let mut del_transport = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            Some("rust-network-2"),
            NetworkOutcome::Response {
                response: RawHttpResponse {
                    status: 200u16.into(),
                    headers: vec![],
                    body: Vec::new(),
                },
                provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
            },
        )
    });
    let del_outcome = exchange_delete_session(&policy, &route, &mut del_transport, &session);
    assert_eq!(del_outcome, RefreshExchange::Accepted(()));
    assert_eq!(del_transport.sends, 1);
}

#[test]
fn invalid_2xx() {
    let policy = ExecutionPolicy::new().unwrap();
    let endpoint = "https://pds.example";
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(endpoint, Some("refresh-secret-token"));

    for bad_body in [
        br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"new-access"}"#.to_vec(),
        b"not-json".to_vec(),
    ] {
        let mut transport = InjectedTransport::new(endpoint, move |_, instruction| {
            make_execution(
                instruction,
                Some("rust-network-1"),
                NetworkOutcome::Response {
                    response: RawHttpResponse {
                        status: 200u16.into(),
                        headers: vec![RawHeaderField {
                            name: "content-type".into(),
                            value: b"application/json".to_vec(),
                        }],
                        body: bad_body.clone(),
                    },
                    provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
                },
            )
        });
        let outcome = exchange_refresh_session(&policy, &route, &mut transport, &session);
        assert!(matches!(outcome, RefreshExchange::Unknown(_)));
    }

    let mut non_empty_delete = InjectedTransport::new(endpoint, |_, instruction| {
        make_execution(
            instruction,
            Some("rust-network-2"),
            NetworkOutcome::Response {
                response: RawHttpResponse {
                    status: 200u16.into(),
                    headers: vec![],
                    body: b"{\"unexpected\":true}".to_vec(),
                },
                provenance: necoherence::network_effect::HeaderProvenance::LibraryObserved,
            },
        )
    });
    assert_eq!(
        exchange_delete_session(&policy, &route, &mut non_empty_delete, &session),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::DeleteSession,
            cause: UnknownCause::InvalidResponseSchema,
        })
    );

    let mut store = MemoryStore::default();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let oauth_endpoint = format!("http://{addr}");
    let oauth_ep_clone = oauth_endpoint.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let server = thread::spawn(move || {
        while !stop_flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut buf).unwrap();
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..end]);
                            let len = head
                                .lines()
                                .find_map(|l| {
                                    l.split_once(':')
                                        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                })
                                .unwrap_or(0);
                            if raw.len() >= end + 4 + len {
                                break;
                            }
                        }
                    }
                    let req = String::from_utf8_lossy(&raw);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, headers, body) = if first_line
                        .contains("/.well-known/oauth-protected-resource")
                    {
                        (
                            200,
                            vec![("content-type", "application/json"), ("DPoP-Nonce", "n1")],
                            format!("{{\"resource\":\"{oauth_ep_clone}\",\"authorization_servers\":[\"{oauth_ep_clone}\"]}}"),
                        )
                    } else if first_line.contains("/.well-known/oauth-authorization-server") {
                        (
                            200,
                            vec![("content-type", "application/json"), ("DPoP-Nonce", "n1")],
                            format!("{{\"issuer\":\"{oauth_ep_clone}\",\"authorization_endpoint\":\"{oauth_ep_clone}/authorize\",\"token_endpoint\":\"{oauth_ep_clone}/token\",\"pushed_authorization_request_endpoint\":\"{oauth_ep_clone}/par\",\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"code_challenge_methods_supported\":[\"S256\"],\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"],\"token_endpoint_auth_signing_alg_values_supported\":[\"ES256\"],\"scopes_supported\":[\"atproto\"],\"authorization_response_iss_parameter_supported\":true,\"require_pushed_authorization_requests\":true,\"client_id_metadata_document_supported\":true,\"dpop_signing_alg_values_supported\":[\"ES256\"]}}"),
                        )
                    } else if first_line.contains("/par") {
                        (
                            201,
                            vec![("content-type", "application/json"), ("DPoP-Nonce", "n1")],
                            "{\"request_uri\":\"urn:ietf:params:oauth:request_uri:req1\",\"expires_in\":90}".into(),
                        )
                    } else if req.contains("grant_type=authorization_code") {
                        (
                            200,
                            vec![("content-type", "application/json"), ("DPoP-Nonce", "n1")],
                            "{\"access_token\":\"acc0\",\"token_type\":\"DPoP\",\"scope\":\"atproto\",\"sub\":\"did:plc:abcdefghijklmnopqrstuvwx\",\"refresh_token\":\"ref0\"}".into(),
                        )
                    } else {
                        (
                            200,
                            vec![("content-type", "application/json")],
                            "{\"access_token\":\"acc1\",\"token_type\":\"DPoP\",\"scope\":\"atproto\",\"sub\":\"did:plc:abcdefghijklmnopqrstuvwx\",\"refresh_token\":\"ref1\"}".into(),
                        )
                    };
                    let mut wire = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (k, v) in headers {
                        wire.push_str(&format!("{k}: {v}\r\n"));
                    }
                    wire.push_str("\r\n");
                    wire.push_str(&body);
                    stream.write_all(wire.as_bytes()).unwrap();
                    stream.flush().unwrap();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("{e}"),
            }
        }
    });

    let did = Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
    let doc = serde_json::json!({
        "id": did.as_str(),
        "service": [{
            "id": format!("{}#atproto_pds", did.as_str()),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": oauth_endpoint
        }]
    });
    let mut id_resolver = ResolvingIdentity::new(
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
    let subject = neco_atproto::oauth::OAuthLoginSubject {
        identity: id_resolver
            .resolve_identity(&neco_atproto_core::AtIdentifier::Did(did))
            .unwrap(),
        login_hint: "did:plc:abcdefghijklmnopqrstuvwx".into(),
    };
    let mut http = OAuthHttpClient::new(
        OAuthNetwork::Development,
        HostConfiguration {
            request_body_limit: 65536u64.into(),
            response_body_limit: 65536u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
        Duration::from_secs(2),
    )
    .unwrap();
    let oauth_client = neco_atproto::oauth::OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:8181/cb").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let auth = neco_atproto::oauth::oauth_begin(
        &mut http,
        &mut store,
        subject,
        oauth_client,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let pending: serde_json::Value =
        serde_json::from_slice(store.values_for_test(&auth.pending)).unwrap();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", pending["state"].as_str().unwrap())
        .append_pair("iss", pending["issuer"].as_str().unwrap())
        .append_pair("code", "code-1")
        .finish();
    neco_atproto::oauth::oauth_complete(
        &mut http,
        &mut store,
        &auth.pending,
        &query,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let report =
        neco_atproto::oauth::oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default())
            .unwrap();
    assert_eq!(
        report.map(|_| ()),
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::OAuthRefresh,
            cause: UnknownCause::MissingDpopNonce,
        }))
    );
    stop.store(true, Ordering::SeqCst);
    server.join().unwrap();
}

trait StoreExt {
    fn values_for_test(&self, pending: &neco_atproto::oauth::OAuthPendingHandle) -> &[u8];
}
impl StoreExt for MemoryStore {
    fn values_for_test(&self, pending: &neco_atproto::oauth::OAuthPendingHandle) -> &[u8] {
        self.pending[pending.store_key()].as_bytes()
    }
}

#[test]
fn redaction() {
    let secret = "super-secret-refresh-token-marker";
    let (endpoint, _, server) = start_local_server(vec![LocalReply {
        status: 200,
        headers: vec![("content-type", "application/json")],
        body: format!("{{\"did\":\"did:plc:abcdefghijklmnopqrstuvwx\",\"handle\":\"alice.test\",\"accessJwt\":\"acc-marker\",\"refreshJwt\":\"{secret}\"}}"),
    }]);
    let mut client = AtprotoClient::new(&endpoint).unwrap();
    let session = client.login("alice.test", "pw").unwrap().clone();
    assert_eq!(session.did, "did:plc:abcdefghijklmnopqrstuvwx");
    assert_eq!(session.handle, "alice.test");

    let not_sent = NotSentFailure {
        operation: ExchangeOperation::RefreshSession,
        cause: NotSentCause::ConnectFailed,
    };
    let unknown = UnknownFailure {
        operation: ExchangeOperation::OAuthRefresh,
        cause: UnknownCause::ServerErrorStatus(500),
    };
    let rejection = Rejection {
        status: 400,
        error: Some(OAuthErrorName::InvalidGrant),
    };
    let challenge = ChallengeObservation {
        status: 400,
        error: Some(OAuthErrorName::UseDpopNonce),
    };
    for text in [
        format!("{not_sent:?} {not_sent}"),
        format!("{unknown:?} {unknown}"),
        format!("{rejection:?} {rejection}"),
        format!("{challenge:?} {challenge}"),
    ] {
        assert!(!text.contains(secret));
    }
    assert_eq!(not_sent.cause, NotSentCause::ConnectFailed);
    assert_eq!(unknown.cause, UnknownCause::ServerErrorStatus(500));
    assert_eq!(rejection.error, Some(OAuthErrorName::InvalidGrant));
    assert_eq!(challenge.error, Some(OAuthErrorName::UseDpopNonce));
    server.join().unwrap();
}

#[test]
fn server_5xx() {
    let (endpoint, requests, server) = start_local_server(vec![
        LocalReply {
            status: 500,
            headers: vec![("content-type", "application/json")],
            body: "{\"error\":\"InternalServerError\"}".into(),
        },
        LocalReply {
            status: 502,
            headers: vec![("content-type", "application/json")],
            body: "{\"error\":\"BadGateway\"}".into(),
        },
    ]);
    let sdk_client = Client::new().unwrap();
    let route = RouteSelection::new(&endpoint, RouteRole::PdsAccount).unwrap();
    let session = bearer_session(&endpoint, Some("refresh-secret-5xx"));
    let mut adapter = neco_atproto_xrpc::HttpHostAdapter::new(
        &endpoint,
        "test",
        neco_atproto::xrpc_http_configuration(),
    );

    let r500 = sdk_client.refresh_session_exchange(route.clone(), &mut adapter, &session);
    assert_eq!(
        r500.map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::ServerErrorStatus(500),
        })
    );

    let r502 = sdk_client.refresh_session_exchange(route, &mut adapter, &session);
    assert_eq!(
        r502.map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::ServerErrorStatus(502),
        })
    );

    server.join().unwrap();
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[test]
fn sdk_refresh_string_unexposed() {
    let refresh_1 = "refresh-secret-one-marker";
    let refresh_2 = "refresh-secret-two-marker";
    let (endpoint, _, server) = start_local_server(vec![
        LocalReply {
            status: 200,
            headers: vec![("content-type", "application/json")],
            body: format!("{{\"did\":\"did:plc:abcdefghijklmnopqrstuvwx\",\"handle\":\"alice.test\",\"accessJwt\":\"access-1\",\"refreshJwt\":\"{refresh_1}\"}}"),
        },
        LocalReply {
            status: 200,
            headers: vec![("content-type", "application/json")],
            body: format!("{{\"did\":\"did:plc:abcdefghijklmnopqrstuvwx\",\"handle\":\"alice.test\",\"accessJwt\":\"access-2\",\"refreshJwt\":\"{refresh_2}\"}}"),
        },
    ]);
    let bearer_only = AtprotoClient::new(&endpoint).unwrap().with_bearer(
        "did:plc:abcdefghijklmnopqrstuvwx",
        "alice.test",
        "access-0",
    );
    assert!(!bearer_only.session().unwrap().has_refresh());
    assert!(!format!("{:?}", bearer_only.session().unwrap()).contains("access-0"));

    let mut authed = AtprotoClient::new(&endpoint).unwrap();
    let login_session = authed.login("alice.test", "pw").unwrap();
    assert!(!login_session.has_refresh());
    let login_debug = format!("{login_session:?}");
    assert!(!login_debug.contains(refresh_1));
    assert!(!login_debug.contains("access-1"));

    let RefreshExchange::Accepted(refreshed_session) = authed.refresh_session_exchange() else {
        panic!("expected Accepted from refresh_session_exchange");
    };
    assert!(!refreshed_session.has_refresh());
    let refreshed_debug = format!("{refreshed_session:?}");
    assert!(!refreshed_debug.contains(refresh_2));
    assert!(!refreshed_debug.contains("access-2"));

    assert!(matches!(
        authed.call("com.atproto.server.refreshSession", None, None),
        Err(neco_atproto::ClientFailure::RefreshViaRecipeOnly(_))
    ));
    server.join().unwrap();
}
