mod support;
use neco_atproto::{
    self as sdk, Client, ExecutionContext, ExecutionEvidence, InputBody, OperationInput,
    OperationOutput, OperationSelection, PolicyFailure, RouteRole, RouteSelection, SdkCause,
    SdkFailureKind, ServiceCredential, ServiceTokenPurpose,
};
use neco_atproto_xrpc::{
    ExecutionFailure, HttpHostAdapter, OperationExecution, OperationExecutor, XrpcOrigin,
};
use necoherence::{
    exact_json::JsonValue,
    network_effect::{HostConfiguration, HttpWireInstruction},
};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
    time::Duration,
};

fn exact(text: &str) -> JsonValue {
    necoherence::exact_json::parse_json_text(text).unwrap()
}
fn empty() -> OperationInput<'static> {
    OperationInput {
        parameters: exact("{}"),
        body: InputBody::Empty,
    }
}
fn fixture(
    responses: Vec<(u16, &'static str, Vec<u8>)>,
) -> (String, mpsc::Receiver<Vec<u8>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let thread = thread::spawn(move || {
        for (status, mime, body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut request = Vec::new();
            let mut bytes = [0u8; 4096];
            loop {
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&bytes[..n]);
                if let Some(end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&request[..end]);
                    let length = header
                        .lines()
                        .find_map(|line| {
                            line.split_once(':')
                                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                                .map(|(_, value)| value.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if request.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            tx.send(request).unwrap();
            write!(stream, "HTTP/1.1 {status} Result\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (origin, rx, thread)
}
fn host(origin: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        origin,
        "sdk-focused-test",
        HostConfiguration {
            request_body_limit: 1048576u64.into(),
            response_body_limit: 1048576u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    )
}
fn session(origin: &str) -> sdk::credentials::StoredSession {
    sdk::credentials::StoredSession::bearer(
        neco_atproto_core::Did::new("did:plc:issuer").unwrap(),
        sdk::HttpUrl::parse(origin).unwrap(),
        "access-secret".into(),
        Some("refresh-secret".into()),
    )
    .unwrap()
}
fn input(parameters: &str) -> OperationInput<'static> {
    OperationInput {
        parameters: exact(parameters),
        body: InputBody::Empty,
    }
}
fn bytes(text: &str) -> Vec<u8> {
    text.as_bytes().to_vec()
}
struct NoDispatch {
    origin: String,
    calls: usize,
}
impl OperationExecutor for NoDispatch {
    fn endpoint(&self) -> &str {
        &self.origin
    }
    fn execute(
        &mut self,
        _: &str,
        _: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        self.calls += 1;
        panic!("preflight must reject before transport")
    }
}
fn no_dispatch(origin: &str) -> NoDispatch {
    NoDispatch {
        origin: origin.into(),
        calls: 0,
    }
}
fn failure(result: Result<sdk::OperationResponse, sdk::SdkFailure>) -> sdk::SdkFailure {
    match result {
        Err(failure) => failure,
        Ok(_) => panic!("failure required"),
    }
}

#[test]
fn json_preservation_repeated_query_defaults_unknown_output() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![(
        200,
        "application/json",
        bytes("{\"profiles\":[],\"future\":{\"n\":9007199254740993}}"),
    )]);
    let mut executor = host(&origin);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new(&origin, RouteRole::PublicAppView).unwrap(),
        &mut executor,
    )
    .unwrap();
    let response = client
        .execute(
            OperationSelection::Lexicon("app.bsky.actor.getProfiles"),
            input("{\"actors\":[\"alice.test\",\"bob.test\"]}"),
            &mut context,
        )
        .unwrap();
    let request = String::from_utf8(rx.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap();
    assert!(request.contains("actors=alice.test&actors=bob.test"));
    assert!(!request.to_ascii_lowercase().contains("authorization:"));
    let OperationOutput::Json(value) = response.output else {
        panic!()
    };
    let typed = sdk::adapter::codec(value.type_id()).unwrap();
    let sdk::adapter::CodecLookup::Codec(codec) = typed else {
        panic!()
    };
    let json = codec
        .encode(sdk::initialize_lexicon().unwrap(), value)
        .unwrap();
    assert!(json.contains("9007199254740993"));
    assert!(matches!(response.execution, ExecutionEvidence::Network(_)));
    server.join().unwrap();
}

#[test]
fn unit_and_binary_content_length_and_media_type() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![
        (200, "application/json", vec![]),
        (200, "application/vnd.ipld.car", vec![0, 1, 255]),
    ]);
    let mut executor = host(&origin);
    let session = session(&origin);
    let route = RouteSelection::new(&origin, RouteRole::PdsRepository).unwrap();
    let mut context = ExecutionContext::bearer(route, &mut executor, &session).unwrap();
    let response = client
        .execute(
            OperationSelection::Lexicon("com.atproto.repo.importRepo"),
            OperationInput {
                parameters: exact("{}"),
                body: InputBody::Binary {
                    media_type: "application/vnd.ipld.car",
                    bytes: &[0, 1, 255],
                },
            },
            &mut context,
        )
        .unwrap();
    assert!(matches!(response.output, OperationOutput::Empty));
    let request = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let request = String::from_utf8_lossy(&request).to_ascii_lowercase();
    assert!(request.contains("content-length: 3\r\n"));
    assert_eq!(request.matches("content-type:").count(), 1);
    drop(context);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new(&origin, RouteRole::PdsPublic).unwrap(),
        &mut executor,
    )
    .unwrap();
    let response = client
        .execute(
            OperationSelection::Lexicon("com.atproto.sync.getRepo"),
            input("{\"did\":\"did:plc:someone-else\"}"),
            &mut context,
        )
        .unwrap();
    let OperationOutput::Binary { bytes, .. } = response.output else {
        panic!()
    };
    assert_eq!(bytes, vec![0, 1, 255]);
    rx.recv_timeout(Duration::from_secs(10)).unwrap();
    server.join().unwrap();
}

#[test]
fn unit_and_binary_invalid_before_dispatch() {
    let client = Client::new().unwrap();
    let mut executor = no_dispatch("http://127.0.0.1:2583");
    let session = session(executor.endpoint());
    {
        let mut context = ExecutionContext::bearer(
            RouteSelection::new(executor.endpoint(), RouteRole::PdsRepository).unwrap(),
            &mut executor,
            &session,
        )
        .unwrap();
        let result = client.execute(
            OperationSelection::Lexicon("com.atproto.repo.importRepo"),
            OperationInput {
                parameters: exact("{}"),
                body: InputBody::Binary {
                    media_type: "video/mp4",
                    bytes: b"secret",
                },
            },
            &mut context,
        );
        assert!(matches!(failure(result).cause(), SdkCause::Wire(_)));
    }
    assert_eq!(executor.calls, 0);
}

#[test]
fn anonymous_bearer_local_origin_app_password_save_decode_dispatch() {
    let client = Client::new().unwrap();
    let auth = "{\"did\":\"did:plc:issuer\",\"handle\":\"issuer.test\",\"accessJwt\":\"access-secret\",\"refreshJwt\":\"refresh-secret\"}";
    let (origin, rx, server) = fixture(vec![
        (200, "application/json", bytes(auth)),
        (
            200,
            "application/json",
            bytes("{\"did\":\"did:plc:issuer\",\"handle\":\"issuer.test\"}"),
        ),
    ]);
    let mut executor = host(&origin);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new(&origin, RouteRole::PdsAccount).unwrap(),
        &mut executor,
    )
    .unwrap();
    let response = client
        .execute(
            OperationSelection::Lexicon("com.atproto.server.createSession"),
            OperationInput {
                parameters: exact("{}"),
                body: InputBody::Json(exact(
                    "{\"identifier\":\"issuer.test\",\"password\":\"app-password-secret\"}",
                )),
            },
            &mut context,
        )
        .unwrap();
    let auth: serde_json::Value = response.http.decode_json().unwrap();
    let original = sdk::credentials::StoredSession::bearer(
        neco_atproto_core::Did::new(auth["did"].as_str().unwrap()).unwrap(),
        sdk::HttpUrl::parse(&origin).unwrap(),
        auth["accessJwt"].as_str().unwrap().into(),
        Some(auth["refreshJwt"].as_str().unwrap().into()),
    )
    .unwrap();
    let encoded = original.encode().unwrap();
    let restored =
        sdk::credentials::StoredSession::decode(sdk::oauth::OAuthNetwork::Public, &encoded)
            .unwrap();
    assert!(restored
        .binding()
        .resource()
        .as_str()
        .starts_with("http://"));
    drop(context);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new(&origin, RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &restored,
    )
    .unwrap();
    client
        .execute(
            OperationSelection::Lexicon("com.atproto.server.getSession"),
            empty(),
            &mut context,
        )
        .unwrap();
    let first = String::from_utf8(rx.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap();
    let second = String::from_utf8(rx.recv_timeout(Duration::from_secs(10)).unwrap()).unwrap();
    assert!(first.contains("app-password-secret"));
    assert!(!first.to_ascii_lowercase().contains("authorization:"));
    assert!(second
        .to_ascii_lowercase()
        .contains("authorization: bearer access-secret"));
    server.join().unwrap();
    let local2583 = session("http://127.0.0.1:2583");
    assert_eq!(
        sdk::credentials::StoredSession::decode(
            sdk::oauth::OAuthNetwork::Public,
            &local2583.encode().unwrap()
        )
        .unwrap()
        .binding()
        .resource()
        .as_str(),
        "http://127.0.0.1:2583/"
    );
}

#[test]
fn anonymous_bearer_local_origin_explicit_policy_and_other_subject() {
    let client = Client::new().unwrap();
    let mut executor = no_dispatch("http://127.0.0.1:2583");
    {
        let mut context = ExecutionContext::anonymous(
            RouteSelection::new(executor.endpoint(), RouteRole::PdsAccountGateway).unwrap(),
            &mut executor,
        )
        .unwrap();
        let failure = failure(client.execute(
            OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
            empty(),
            &mut context,
        ));
        assert!(matches!(
            failure.cause(),
            SdkCause::Policy(PolicyFailure::Route)
        ));
    }
    assert_eq!(executor.calls, 0);
    let (origin, rx, server) = fixture(vec![(200, "application/json", bytes("{}"))]);
    let mut executor = host(&origin);
    let session = session(&origin);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new(&origin, RouteRole::PdsRepository).unwrap(),
        &mut executor,
        &session,
    )
    .unwrap();
    client.execute(OperationSelection::Lexicon("com.atproto.repo.deleteRecord"), OperationInput { parameters: exact("{}"), body: InputBody::Json(exact("{\"repo\":\"different.test\",\"collection\":\"app.bsky.feed.post\",\"rkey\":\"abc\"}")) }, &mut context).unwrap();
    assert!(String::from_utf8(rx.recv().unwrap())
        .unwrap()
        .contains("\"repo\":\"different.test\""));
    server.join().unwrap();
}

fn service(
    session: &sdk::credentials::StoredSession,
    aud: &str,
    lxm: &str,
    expires: u64,
    purpose: ServiceTokenPurpose,
    recipient: &str,
) -> ServiceCredential {
    ServiceCredential::acquired(
        session,
        neco_atproto_core::Did::new(aud).unwrap(),
        neco_atproto_core::Nsid::new(lxm).unwrap(),
        expires,
        purpose,
        XrpcOrigin::parse(recipient).unwrap(),
        "service-secret".into(),
    )
    .unwrap()
}
#[test]
fn service_and_video_binding_generic_wrapper_and_explicit_provider_rejection() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![(200, "application/json", bytes("{\"jobStatus\":{\"jobId\":\"j\",\"did\":\"did:plc:issuer\",\"state\":\"JOB_STATE_PROCESSING\"}}"))]);
    let issuer = session("https://pds.example:8443");
    let credential = service(
        &issuer,
        "did:example:explicit-audience",
        "app.bsky.video.uploadVideo",
        2000,
        ServiceTokenPurpose::DelegatedService,
        &origin,
    );
    let mut executor = host(&origin);
    let mut context = ExecutionContext::service(
        RouteSelection::new(&origin, RouteRole::Video).unwrap(),
        &mut executor,
        &credential,
        100,
    )
    .unwrap();
    let output = sdk::sdk::upload_video(&client, &mut context, "video/mp4", b"video").unwrap();
    assert_eq!(output.output.jobStatus.jobId, "j");
    let request = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(request.starts_with("POST /xrpc/app.bsky.video.uploadVideo HTTP"));
    assert!(request
        .to_ascii_lowercase()
        .contains("authorization: bearer service-secret"));
    server.join().unwrap();
    let mut executor = no_dispatch("https://video.bsky.app");
    let good = service(
        &issuer,
        "did:web:pds.example",
        "com.atproto.repo.uploadBlob",
        1900,
        ServiceTokenPurpose::DelegatedService,
        "https://video.bsky.app",
    );
    let bad = service(
        &issuer,
        "did:web:pds.example:8443",
        "com.atproto.repo.uploadBlob",
        1900,
        ServiceTokenPurpose::DelegatedService,
        "https://video.bsky.app",
    );
    for (credential, did, check) in [
        (
            &bad,
            "did:plc:issuer",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::Audience))
                as fn(&PolicyFailure) -> bool,
        ),
        (
            &good,
            "did:plc:other",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::ProviderSubject))
                as fn(&PolicyFailure) -> bool,
        ),
    ] {
        let mut context = ExecutionContext::service(
            RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
            &mut executor,
            credential,
            100,
        )
        .unwrap();
        let result = sdk::sdk::upload_video_bluesky_provider(
            &client,
            &mut context,
            neco_atproto_core::Did::new(did).unwrap(),
            "test.mp4".into(),
            b"video",
        );
        let Err(failure) = result else { panic!() };
        assert!(matches!(failure.cause(), SdkCause::Policy(value) if check(value)));
    }
    assert_eq!(executor.calls, 0);
}

#[test]
fn service_and_video_binding_header_order_acquisition_and_expiry() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![(
        200,
        "application/json",
        bytes("{\"token\":\"service-secret\"}"),
    )]);
    let mut executor = host(&origin);
    let issuer = session(&origin);
    let route = RouteSelection::new(&origin, RouteRole::PdsAccount)
        .unwrap()
        .with_headers(vec![
            ("X-Ordinary".into(), b"one".to_vec()),
            ("X-Ordinary".into(), b"two".to_vec()),
        ])
        .unwrap();
    let mut context = ExecutionContext::bearer(route, &mut executor, &issuer).unwrap();
    let response = client.execute(OperationSelection::Lexicon("com.atproto.server.getServiceAuth"), input("{\"aud\":\"did:web:pds.example\",\"lxm\":\"com.atproto.repo.uploadBlob\",\"exp\":1900}"), &mut context).unwrap();
    let token: serde_json::Value = response.http.decode_json().unwrap();
    let credential = ServiceCredential::acquired(
        &issuer,
        neco_atproto_core::Did::new("did:web:pds.example").unwrap(),
        neco_atproto_core::Nsid::new("com.atproto.repo.uploadBlob").unwrap(),
        1900,
        ServiceTokenPurpose::DelegatedService,
        XrpcOrigin::parse("https://video.bsky.app").unwrap(),
        token["token"].as_str().unwrap().into(),
    )
    .unwrap();
    assert_eq!(credential.issuer_account().as_str(), "did:plc:issuer");
    assert_eq!(credential.expires_at(), 1900);
    let request = String::from_utf8(rx.recv().unwrap())
        .unwrap()
        .to_ascii_lowercase();
    assert!(request.find("x-ordinary: one").unwrap() < request.find("x-ordinary: two").unwrap());
    server.join().unwrap();
    let mut executor = no_dispatch("https://video.bsky.app");
    let mut context = ExecutionContext::service(
        RouteSelection::new(executor.endpoint(), RouteRole::Video).unwrap(),
        &mut executor,
        &credential,
        1900,
    )
    .unwrap();
    let Err(failure) = sdk::sdk::upload_video_bluesky_provider(
        &client,
        &mut context,
        neco_atproto_core::Did::new("did:plc:issuer").unwrap(),
        "a.mp4".into(),
        b"v",
    ) else {
        panic!()
    };
    assert!(matches!(
        failure.cause(),
        SdkCause::Policy(PolicyFailure::Expiry)
    ));
    assert!(
        RouteSelection::new("https://video.bsky.app", RouteRole::Video)
            .unwrap()
            .with_headers(vec![("Authorization".into(), b"secret".to_vec())])
            .is_err()
    );
}

#[test]
fn owned_failure_preservation_remote_and_safe_source_chain() {
    for (body, mime, kind) in [
        (
            "{\"error\":\"InvalidRequest\",\"message\":\"remote-secret\"}",
            "application/json",
            SdkFailureKind::UnknownRemote,
        ),
        (
            "{\"error\":3,\"message\":\"remote-secret\"}",
            "application/json",
            SdkFailureKind::MalformedRemote,
        ),
        (
            "{\"error\":\"InvalidRequest\",\"message\":\"remote-secret\"}",
            "text/plain",
            SdkFailureKind::MalformedRemote,
        ),
    ] {
        let client = Client::new().unwrap();
        let (origin, rx, server) = fixture(vec![(400, mime, bytes(body))]);
        let mut executor = host(&origin);
        let mut context = ExecutionContext::anonymous(
            RouteSelection::new(&origin, RouteRole::PublicAppView).unwrap(),
            &mut executor,
        )
        .unwrap();
        let failure = failure(client.execute(
            OperationSelection::Lexicon("app.bsky.actor.getProfile"),
            input("{\"actor\":\"secret.test\"}"),
            &mut context,
        ));
        assert_eq!(failure.kind, kind);
        assert_eq!(failure.operation_identity, "app.bsky.actor.getProfile");
        drop(context);
        drop(executor);
        drop(client);
        assert!(failure.observation().is_some());
        assert_eq!(
            failure.to_string().contains("remote-secret"),
            kind == SdkFailureKind::UnknownRemote
        );
        assert!(!failure.to_string().contains("secret.test"));
        let mut text = format!("{failure:?}");
        let mut source = std::error::Error::source(&failure);
        while let Some(cause) = source {
            text.push_str(&format!(" {cause:?} {cause}"));
            source = cause.source();
        }
        assert!(!text.contains("remote-secret"));
        assert!(!text.contains("secret.test"));
        rx.recv().unwrap();
        server.join().unwrap();
    }
}

#[test]
fn owned_failure_preservation_invalid_output_and_subscription() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![(
        200,
        "application/json",
        bytes("{\"secret\":\"access-secret\"}"),
    )]);
    let mut executor = host(&origin);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new(&origin, RouteRole::PublicAppView).unwrap(),
        &mut executor,
    )
    .unwrap();
    let failure = failure(client.execute(
        OperationSelection::Lexicon("app.bsky.actor.getProfile"),
        input("{\"actor\":\"alice.test\"}"),
        &mut context,
    ));
    assert!(matches!(
        failure.cause(),
        SdkCause::Wire(wire) if wire.response_kind() == Some(sdk::wire::ResponseKind::Schema)
    ));
    assert!(failure.observation().is_some());
    assert!(!format!("{failure:?} {failure}").contains("access-secret"));
    rx.recv().unwrap();
    server.join().unwrap();
    let stream_failure = match client.execute(
        OperationSelection::Lexicon("com.atproto.sync.subscribeRepos"),
        empty(),
        &mut context,
    ) {
        Err(failure) => failure,
        Ok(_) => panic!(),
    };
    assert!(matches!(
        stream_failure.cause(),
        SdkCause::Policy(PolicyFailure::SubscriptionRequiresStream)
    ));
}

#[test]
fn oauth_linkage_public_store_failure_and_https_context() {
    use sdk::oauth::*;
    struct FailingStore;
    impl OAuthSessionStore for FailingStore {
        fn load(
            &mut self,
            _: &store::PendingKey,
        ) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
            Err(OAuthStoreFailure::io(
                OAuthStoreOperation::Load,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fail"),
            ))
        }
        fn save(
            &mut self,
            _: &store::PendingKey,
            _: &OAuthStoredBytes,
        ) -> Result<(), OAuthStoreFailure> {
            panic!()
        }
        fn remove(&mut self, _: &store::PendingKey) -> Result<(), OAuthStoreFailure> {
            panic!()
        }
        fn read_active(&mut self) -> Result<slot::Versioned<slot::Occupant>, OAuthStoreFailure> {
            Err(OAuthStoreFailure::io(
                OAuthStoreOperation::ReadActive,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fail"),
            ))
        }
        fn replace_active(
            &mut self,
            _: slot::SessionRevision,
            _: slot::Occupant,
        ) -> Result<slot::SessionRevision, OAuthStoreFailure> {
            panic!()
        }
        fn clear_active(
            &mut self,
            _: slot::SessionRevision,
        ) -> Result<slot::SessionRevision, OAuthStoreFailure> {
            panic!()
        }
        fn lock_refresh(
            &mut self,
            _: Duration,
        ) -> Result<slot::RefreshLockGuard, OAuthStoreFailure> {
            panic!()
        }
        fn read_nonce(
            &mut self,
            _: &store::NonceKey,
        ) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
            panic!()
        }
        fn write_nonce(
            &mut self,
            _: &store::NonceKey,
            _: &DpopNonce,
        ) -> Result<(), OAuthStoreFailure> {
            panic!()
        }
    }
    let client = Client::new().unwrap();
    let configuration = HostConfiguration {
        request_body_limit: 1024u64.into(),
        response_body_limit: 1024u64.into(),
        cancellation: None,
        monotonic_clock: None,
    };
    let mut http = OAuthHttpClient::new(
        sdk::oauth::OAuthNetwork::Public,
        configuration,
        Duration::from_secs(1),
    )
    .unwrap();
    let mut store = FailingStore;
    assert!(ExecutionContext::oauth(
        RouteSelection::new("http://127.0.0.1:2583", RouteRole::PdsAccountGateway).unwrap(),
        &mut http,
        &mut store,
        OAuthExecutionControl::default()
    )
    .is_err());
    let mut context = ExecutionContext::oauth(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
        &mut http,
        &mut store,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let result = client.execute(
        OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
        empty(),
        &mut context,
    );
    let failure = failure(result);
    assert!(
        matches!(failure.cause(), SdkCause::OAuth(cause) if cause.kind == OAuthFailureKind::Store && cause.cause.store_operation == Some(OAuthStoreOperation::ReadActive))
    );
}

#[test]
fn service_and_video_binding_provider_bare_native_output_no_fallback() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let issuer = session("https://pds.example:8443");
    let credential = service(
        &issuer,
        "did:web:pds.example",
        "com.atproto.repo.uploadBlob",
        1900,
        ServiceTokenPurpose::DelegatedService,
        "https://video.bsky.app",
    );
    let bare = b"{\"jobId\":\"job\",\"did\":\"did:plc:issuer\",\"state\":\"JOB_STATE_PROCESSING\",\"future\":null}".to_vec();
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let (mut executor, requests) = MockExecutor::with_endpoint("https://video.bsky.app", vec![mock_response(200, headers.clone(), bare.clone()), mock_response(200, headers.clone(), b"{\"jobStatus\":{\"jobId\":\"job\",\"did\":\"did:plc:issuer\",\"state\":\"JOB_STATE_PROCESSING\"}}".to_vec())]);
    let mut context = ExecutionContext::service(
        RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
        &mut executor,
        &credential,
        100,
    )
    .unwrap();
    let response = sdk::sdk::upload_video_bluesky_provider(
        &client,
        &mut context,
        neco_atproto_core::Did::new("did:plc:issuer").unwrap(),
        "test.mp4".into(),
        b"video",
    )
    .unwrap();
    assert_eq!(response.output.jobId, "job");
    assert!(response.output.extras.contains(&(
        "future".into(),
        necoherence::semantic_codegen_runtime::Nullable::Null,
    )));
    let ExecutionEvidence::Network(evidence) = response.execution else {
        panic!()
    };
    assert_eq!(evidence.issued_command_count, 1);
    assert_eq!(evidence.ledger_record_count, 1);
    assert_eq!(
        necoherence::network_effect::network_attempts(&evidence.state).len(),
        1
    );
    let Err(failure) = sdk::sdk::upload_video_bluesky_provider(
        &client,
        &mut context,
        neco_atproto_core::Did::new("did:plc:issuer").unwrap(),
        "test.mp4".into(),
        b"video",
    ) else {
        panic!()
    };
    assert!(matches!(
        failure.cause(),
        SdkCause::Wire(wire) if wire.response_kind() == Some(sdk::wire::ResponseKind::Schema)
    ));
    let requests = requests.lock();
    assert_eq!(requests.len(), 2);
    assert!(requests[0]
        .path
        .contains("did=did%3Aplc%3Aissuer&name=test.mp4"));
    assert_eq!(requests[0].headers["Content-Length"], "5");
    assert_eq!(requests[0].headers["Content-Type"], "video/mp4");
    drop(requests);
    drop(context);
    let generic_credential = service(
        &issuer,
        "did:example:explicit",
        "app.bsky.video.uploadVideo",
        1900,
        ServiceTokenPurpose::DelegatedService,
        "https://video.bsky.app",
    );
    let (mut executor, _) = MockExecutor::with_endpoint(
        "https://video.bsky.app",
        vec![mock_response(200, headers, bare)],
    );
    let mut context = ExecutionContext::service(
        RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
        &mut executor,
        &generic_credential,
        100,
    )
    .unwrap();
    let Err(failure) = sdk::sdk::upload_video(&client, &mut context, "video/mp4", b"video") else {
        panic!()
    };
    assert!(matches!(
        failure.cause(),
        SdkCause::Wire(wire) if wire.response_kind() == Some(sdk::wire::ResponseKind::Schema)
    ));
}

#[test]
fn owned_failure_preservation_network_owner_evidence() {
    use support::MockExecutor;
    let client = Client::new().unwrap();
    let (mut executor, requests) =
        MockExecutor::with_endpoint("https://app.example", vec![Err("io-secret-witness".into())]);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new("https://app.example", RouteRole::PublicAppView).unwrap(),
        &mut executor,
    )
    .unwrap();
    let failure = failure(client.execute(
        OperationSelection::Lexicon("app.bsky.actor.getProfile"),
        input("{\"actor\":\"alice.test\"}"),
        &mut context,
    ));
    assert_eq!(failure.kind, SdkFailureKind::Network);
    let Some(ExecutionEvidence::Network(execution)) = failure.observation() else {
        panic!()
    };
    assert_eq!(execution.issued_command_count, 1);
    assert_eq!(execution.ledger_record_count, 1);
    assert!(!format!("{failure:?} {failure}").contains("io-secret-witness"));
    assert_eq!(requests.lock().len(), 1);
}

#[test]
fn json_preservation_exact_query_integer_is_checked_before_dispatch() {
    let client = Client::new().unwrap();
    let mut executor = no_dispatch("https://pds.example");
    let issuer = session(executor.endpoint());
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let result = client.execute(
        OperationSelection::Lexicon("com.atproto.server.getServiceAuth"),
        input("{\"aud\":\"did:web:video.bsky.app\",\"exp\":18446744073709551615}"),
        &mut context,
    );
    assert!(matches!(failure(result).cause(), SdkCause::Runtime(_)));
    drop(context);
    assert_eq!(executor.calls, 0);
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let responses = (0..4)
        .map(|_| {
            mock_response(
                200,
                headers.clone(),
                b"{\"token\":\"service-secret\"}".to_vec(),
            )
        })
        .collect();
    let (mut executor, requests) = MockExecutor::with_endpoint("https://pds.example", responses);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    for number in [
        "9223372036854775807",
        "-9223372036854775808",
        "1000.0",
        "10e2",
    ] {
        let parameters = format!("{{\"aud\":\"did:web:video.bsky.app\",\"exp\":{number}}}");
        client
            .execute(
                OperationSelection::Lexicon("com.atproto.server.getServiceAuth"),
                input(&parameters),
                &mut context,
            )
            .unwrap();
    }
    let requests = requests.lock();
    assert!(requests[0].path.contains("exp=9223372036854775807"));
    assert!(requests[1].path.contains("exp=-9223372036854775808"));
    assert!(requests[2].path.contains("exp=1000"));
    assert!(requests[3].path.contains("exp=1000"));
}

#[test]
fn service_and_video_binding_acquisition_from_actual_context_and_checked_expiry() {
    let client = Client::new().unwrap();
    let (origin, rx, server) = fixture(vec![(
        200,
        "application/json",
        bytes("{\"token\":\"service-secret\"}"),
    )]);
    let issuer = session(&origin);
    let mut executor = host(&origin);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new(&origin, RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let credential = client
        .acquire_bluesky_video_upload(&mut context, 100)
        .unwrap();
    assert_eq!(credential.audience().as_str(), "did:web:127.0.0.1");
    assert_eq!(
        credential.issuer_resource().as_url().as_str(),
        issuer.binding().resource().as_str()
    );
    assert_eq!(credential.issuer_account(), issuer.binding().did());
    assert_eq!(credential.lxm().as_str(), "com.atproto.repo.uploadBlob");
    assert_eq!(credential.expires_at(), 1900);
    assert_eq!(credential.purpose(), ServiceTokenPurpose::DelegatedService);
    assert_eq!(
        credential.recipient().as_url().as_str(),
        "https://video.bsky.app/"
    );
    let request = String::from_utf8(rx.recv().unwrap()).unwrap();
    assert!(request.contains("aud=did%3Aweb%3A127.0.0.1"));
    assert!(request.contains("exp=1900"));
    assert!(request.contains("lxm=com.atproto.repo.uploadBlob"));
    server.join().unwrap();
    let mut executor = no_dispatch("https://pds.example");
    let issuer = session(executor.endpoint());
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let Err(failure) = client.acquire_bluesky_video_upload(&mut context, u64::MAX) else {
        panic!()
    };
    assert!(matches!(
        failure.cause(),
        SdkCause::Policy(PolicyFailure::Expiry)
    ));
}

#[test]
fn anonymous_bearer_local_origin_refresh_is_selected_explicitly() {
    use sdk::oauth::{
        slot::*, store::*, DpopNonce, OAuthSessionStore, OAuthStoreFailure, OAuthStoredBytes,
    };
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};

    struct GrantStore {
        active: Versioned<Occupant>,
    }
    impl OAuthSessionStore for GrantStore {
        fn load(&mut self, _: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
            Ok(None)
        }
        fn save(&mut self, _: &PendingKey, _: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
            Ok(())
        }
        fn remove(&mut self, _: &PendingKey) -> Result<(), OAuthStoreFailure> {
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
            let rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
            self.active = Versioned::new(rev, next);
            Ok(rev)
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
            let rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
            self.active = Versioned::new(rev, Occupant::Vacant);
            Ok(rev)
        }
        fn lock_refresh(&mut self, _: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
            Ok(RefreshLockGuard::new(|| {}))
        }
        fn read_nonce(&mut self, _: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
            Ok(None)
        }
        fn write_nonce(&mut self, _: &NonceKey, _: &DpopNonce) -> Result<(), OAuthStoreFailure> {
            Ok(())
        }
    }

    let client = Client::new().unwrap();
    let issuer = session("http://127.0.0.1:2583");
    let rev = SessionRevision::new(1, 1);
    let mut store = GrantStore {
        active: Versioned::new(rev, Occupant::Session(issuer.clone())),
    };
    let ConsumeOutcome::Grant(grant) = RefreshConsumer::consume(
        &mut store,
        rev,
        ConsumePurpose::Refresh,
        Duration::from_secs(1),
    )
    .unwrap() else {
        panic!("expected RefreshGrant");
    };
    let (mut executor, requests) = MockExecutor::with_endpoint(
        "http://127.0.0.1:2583",
        vec![mock_response(200, BTreeMap::new(), Vec::new())],
    );
    let mut context = ExecutionContext::bearer_refresh(
        RouteSelection::new("http://127.0.0.1:2583", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &grant,
    )
    .unwrap();
    client
        .execute(
            OperationSelection::Lexicon("com.atproto.server.deleteSession"),
            empty(),
            &mut context,
        )
        .unwrap();
    assert_eq!(
        requests.lock()[0].headers["Authorization"],
        "Bearer refresh-secret"
    );
    drop(context);
    drop(grant);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("http://127.0.0.1:2583", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let result = client.execute(
        OperationSelection::Lexicon("com.atproto.server.deleteSession"),
        empty(),
        &mut context,
    );
    assert!(matches!(
        failure(result).cause(),
        SdkCause::Policy(PolicyFailure::Route)
    ));
    assert_eq!(requests.lock().len(), 1);
}

#[test]
fn service_and_video_binding_coordinates_and_other_video_lexicons() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let issuer = session("https://pds.example:8443");
    let mut executor = no_dispatch("https://video.bsky.app");
    for (audience, lxm, expires, purpose, recipient, check) in [
        (
            "did:web:pds.example",
            "app.bsky.video.uploadVideo",
            1900,
            ServiceTokenPurpose::DelegatedService,
            "https://video.bsky.app",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::MethodBinding))
                as fn(&PolicyFailure) -> bool,
        ),
        (
            "did:web:pds.example",
            "com.atproto.repo.uploadBlob",
            1900,
            ServiceTokenPurpose::Service,
            "https://video.bsky.app",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::Route)) as fn(&PolicyFailure) -> bool,
        ),
        (
            "did:web:pds.example",
            "com.atproto.repo.uploadBlob",
            100,
            ServiceTokenPurpose::DelegatedService,
            "https://video.bsky.app",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::Expiry)) as fn(&PolicyFailure) -> bool,
        ),
        (
            "did:web:pds.example",
            "com.atproto.repo.uploadBlob",
            1900,
            ServiceTokenPurpose::DelegatedService,
            "https://different.example",
            (|v: &PolicyFailure| matches!(v, PolicyFailure::Recipient))
                as fn(&PolicyFailure) -> bool,
        ),
    ] {
        let credential = service(&issuer, audience, lxm, expires, purpose, recipient);
        let mut context = ExecutionContext::service(
            RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
            &mut executor,
            &credential,
            100,
        )
        .unwrap();
        let Err(failure) = sdk::sdk::upload_video_bluesky_provider(
            &client,
            &mut context,
            neco_atproto_core::Did::new("did:plc:issuer").unwrap(),
            "a.mp4".into(),
            b"video",
        ) else {
            panic!()
        };
        assert!(matches!(failure.cause(), SdkCause::Policy(value) if check(value)));
    }
    assert_eq!(executor.calls, 0);
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let (mut executor, requests) = MockExecutor::with_endpoint("https://video.bsky.app", vec![mock_response(200, headers.clone(), b"{\"canUpload\":true}".to_vec()), mock_response(200, headers, b"{\"jobStatus\":{\"jobId\":\"job\",\"did\":\"did:plc:someone-else\",\"state\":\"JOB_STATE_PROCESSING\"}}".to_vec())]);
    let credential = service(
        &issuer,
        "did:web:video.bsky.app",
        "app.bsky.video.getUploadLimits",
        1900,
        ServiceTokenPurpose::Service,
        "https://video.bsky.app",
    );
    let mut context = ExecutionContext::service(
        RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
        &mut executor,
        &credential,
        100,
    )
    .unwrap();
    let response = sdk::sdk::get_upload_limits(&client, &mut context).unwrap();
    assert!(response.output.canUpload);
    drop(context);
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
        &mut executor,
    )
    .unwrap();
    let parameters = sdk::lexicon::app_bsky_video_getJobStatus__defs_main_parameters {
        jobId: "job".into(),
        extras: vec![],
    };
    assert_eq!(
        sdk::sdk::get_job_status(&client, &mut context, parameters)
            .unwrap()
            .output
            .jobStatus
            .jobId,
        "job"
    );
    assert!(requests.lock()[1].path.ends_with("getJobStatus?jobId=job"));
}

#[test]
fn owned_failure_preservation_declared_remote_error() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let issuer = session("https://pds.example");
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let (mut executor, _) = MockExecutor::with_endpoint(
        "https://pds.example",
        vec![mock_response(
            400,
            headers,
            b"{\"error\":\"BadExpiration\",\"message\":\"remote-secret\"}".to_vec(),
        )],
    );
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let failure = failure(client.execute(
        OperationSelection::Lexicon("com.atproto.server.getServiceAuth"),
        input("{\"aud\":\"did:web:video.bsky.app\"}"),
        &mut context,
    ));
    assert_eq!(failure.kind, SdkFailureKind::DeclaredRemote);
    assert!(matches!(failure.cause(), SdkCause::Xrpc(_)));
    assert!(failure.observation().is_some());
    assert!(!format!("{failure:?}").contains("remote-secret"));
    assert!(failure.to_string().contains("message remote-secret"));
}

#[test]
fn owned_failure_preservation_reducer_rejection_retains_original_type() {
    use necoherence::{
        network_effect::{AttemptIdentity, AttemptInput, NetworkState, PrepareStep},
        request_progression::RequestIdentity,
    };
    struct RejectByLimit;
    impl OperationExecutor for RejectByLimit {
        fn endpoint(&self) -> &str {
            "https://pds.example"
        }
        fn execute(
            &mut self,
            operation: &str,
            instruction: HttpWireInstruction,
        ) -> Result<OperationExecution, ExecutionFailure> {
            let input = AttemptInput {
                attempt: AttemptIdentity {
                    logical: RequestIdentity {
                        kind: operation.into(),
                        provenance: "sdk-reducer-test".into(),
                        revision: 0u8.into(),
                    },
                    ordinal: 0u8.into(),
                },
                instruction,
                deadline: None,
                configuration: HostConfiguration {
                    request_body_limit: 0u8.into(),
                    response_body_limit: 1024u64.into(),
                    cancellation: None,
                    monotonic_clock: None,
                },
            };
            let PrepareStep::Rejected(_, cause) = necoherence::network_effect::prepare(
                NetworkState::default(),
                std::sync::Arc::new(input),
            ) else {
                panic!()
            };
            Err(ExecutionFailure::Reducer(cause))
        }
    }
    let client = Client::new().unwrap();
    let issuer = session("https://pds.example");
    let mut executor = RejectByLimit;
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsRepository).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let failure = failure(client.execute(
        OperationSelection::Lexicon("com.atproto.repo.importRepo"),
        OperationInput {
            parameters: exact("{}"),
            body: InputBody::Binary {
                media_type: "application/vnd.ipld.car",
                bytes: b"secret-payload",
            },
        },
        &mut context,
    ));
    assert!(matches!(
        failure.cause(),
        SdkCause::Execution(ExecutionFailure::Reducer(_))
    ));
    assert!(failure.observation().is_none());
    assert!(!format!("{failure:?} {failure}").contains("secret-payload"));
}

#[test]
fn service_and_video_binding_generic_audience_reference_stays_explicit() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let issuer = session("https://pds.example");
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let (mut gateway, requests) = MockExecutor::with_endpoint(
        "https://pds.example",
        vec![mock_response(
            200,
            headers.clone(),
            b"{\"token\":\"service-secret\"}".to_vec(),
        )],
    );
    let audience = sdk::ServiceAudience::new("did:plc:recipient#explicit_service").unwrap();
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut gateway,
        &issuer,
    )
    .unwrap();
    let credential = client
        .acquire_service(
            &mut context,
            audience,
            neco_atproto_core::Nsid::new("com.atproto.repo.uploadBlob").unwrap(),
            1900,
            ServiceTokenPurpose::DelegatedService,
            XrpcOrigin::parse("https://video.bsky.app").unwrap(),
        )
        .unwrap();
    assert_eq!(
        credential.audience().as_str(),
        "did:plc:recipient#explicit_service"
    );
    assert!(requests.lock()[0]
        .path
        .contains("aud=did%3Aplc%3Arecipient%23explicit_service"));
}

#[test]
fn unit_and_binary_wildcard_response_retains_concrete_media_and_bytes() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let headers = BTreeMap::from([("Content-Type".into(), "image/png; version=1".into())]);
    let (mut executor, _) = MockExecutor::with_endpoint(
        "https://pds.example",
        vec![mock_response(200, headers, vec![0, 128, 255])],
    );
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new("https://pds.example", RouteRole::PdsPublic).unwrap(),
        &mut executor,
    )
    .unwrap();
    let response = client.execute(OperationSelection::Lexicon("com.atproto.sync.getBlob"), input("{\"did\":\"did:plc:issuer\",\"cid\":\"bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku\"}"), &mut context).unwrap();
    let typed = client.project_binary(response).unwrap();
    assert_eq!(typed.output.media_type, "image/png; version=1");
    assert_eq!(typed.output.bytes, vec![0, 128, 255]);
}

#[test]
fn service_and_video_binding_ipv6_hostname_is_provider_literal_only() {
    use std::collections::BTreeMap;
    use support::{mock_response, MockExecutor};
    let client = Client::new().unwrap();
    let issuer = session("http://[::1]:2583");
    let headers = BTreeMap::from([("Content-Type".into(), "application/json".into())]);
    let (mut executor, requests) = MockExecutor::with_endpoint(
        "http://[::1]:2583",
        vec![mock_response(
            200,
            headers,
            b"{\"token\":\"service-secret\"}".to_vec(),
        )],
    );
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("http://[::1]:2583", RouteRole::PdsAccount).unwrap(),
        &mut executor,
        &issuer,
    )
    .unwrap();
    let credential = client
        .acquire_bluesky_video_upload(&mut context, 100)
        .unwrap();
    assert_eq!(credential.audience().as_str(), "did:web:[::1]");
    assert!(requests.lock()[0]
        .path
        .contains("aud=did%3Aweb%3A%5B%3A%3A1%5D"));
}
