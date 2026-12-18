mod support;

use neco_atproto::{
    adapter::{self, AdapterRuntimeFailure},
    credentials::StoredSession,
    goals::{GoalInput, GoalInputs, GoalValue, RecipeId},
    lexicon,
    wire::{ResponseKind, WireFailure},
    AtprotoClient, Client, ClientFailure, ClientSessionFailureKind, ExecutionContext, InputBody,
    OperationInput, OperationSelection, ResponseShapeFailure, RouteRole, RouteSelection, SdkCause,
    SdkFailureKind,
};
use neco_atproto_core::Did;
use neco_atproto_xrpc::OperationExecutor;
use necoherence::{
    exact_json::{JsonSyntaxFailure, JsonValue},
    semantic_codegen_runtime::{Integer, RuntimeFailure},
    semantic_types::ValueCondition,
    semantic_validation::ValidationFailure,
};
use std::collections::BTreeMap;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::Utf8Error;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use support::{mock_response, MockExecutor};

#[derive(Clone, Debug)]
struct ObservedRequest {
    method: String,
    target: String,
    authorization: Option<String>,
    body: String,
}

struct MockAtprotoServer {
    endpoint: String,
    observed: Arc<Mutex<Vec<ObservedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockAtprotoServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let observed = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let obs_clone = Arc::clone(&observed);
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => handle_connection(stream, &obs_clone),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            endpoint,
            observed,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockAtprotoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, observed: &Arc<Mutex<Vec<ObservedRequest>>>) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("").to_owned();
    let mut content_length: usize = 0;
    let mut authorization = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let trimmed = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = trimmed.parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("authorization") {
                authorization = Some(trimmed.to_owned());
            }
        }
    }
    let body_start = header_end + 4;
    while raw.len() < body_start + content_length {
        let n = stream.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let body = String::from_utf8_lossy(&raw[body_start..body_start + content_length]).to_string();
    observed.lock().unwrap().push(ObservedRequest {
        method,
        target: target.clone(),
        authorization,
        body: body.clone(),
    });

    let (status, resp_body) = if target == "/xrpc/com.atproto.server.createSession" {
        if body.contains("\"bad-password\"") {
            (
                "400 Bad Request",
                r#"{"error":"AccountTakedown","message":"taken down"}"#,
            )
        } else {
            (
                "200 OK",
                r#"{"did":"did:plc:alice","handle":"alice.test","accessJwt":"access-tok","refreshJwt":"refresh-tok"}"#,
            )
        }
    } else if target.starts_with("/xrpc/app.bsky.actor.getProfile?") {
        if target.contains("actor=invalid-profile.test") {
            ("200 OK", r#"{"handle":"alice.test"}"#)
        } else {
            (
                "200 OK",
                r#"{"did":"did:plc:alice","handle":"alice.test","displayName":"Alice"}"#,
            )
        }
    } else if target.starts_with("/xrpc/app.bsky.feed.getTimeline") {
        ("200 OK", r#"{"feed":[]}"#)
    } else if target == "/xrpc/com.atproto.repo.createRecord" {
        (
            "200 OK",
            r#"{"uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
    } else if target.starts_with("/xrpc/app.bsky.feed.getPostThread?") {
        (
            "200 OK",
            r#"{"thread":{"$type":"app.bsky.feed.defs#notFoundPost","uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","notFound":true}}"#,
        )
    } else if target.starts_with("/xrpc/com.atproto.identity.resolveHandle?") {
        ("200 OK", r#"{"did":"did:plc:alice"}"#)
    } else {
        (
            "404 Not Found",
            r#"{"error":"NotFound","message":"unknown"}"#,
        )
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

#[test]
fn thin_client_login_helpers_call_recipe_and_errors_over_loopback_http() {
    assert!(matches!(
        AtprotoClient::new("ftp://invalid"),
        Err(ClientFailure::InvalidEndpoint { .. })
    ));

    let server = MockAtprotoServer::start();
    let mut client = AtprotoClient::new(&server.endpoint).unwrap();
    assert!(client.session().is_none());

    assert!(matches!(
        client.create_post("blocked", None),
        Err(ClientFailure::MissingSession(_))
    ));
    assert!(server.observed.lock().unwrap().is_empty());

    let session = client.login("alice.test", "app-password").unwrap().clone();
    assert_eq!(session.did, "did:plc:alice");
    assert_eq!(session.handle, "alice.test");
    assert_eq!(client.session(), Some(&session));
    assert!(!format!("{session:?}").contains("access-tok"));

    let profile = client.get_profile("alice.test").unwrap();
    assert_eq!(profile.0.did, "did:plc:alice");
    assert_eq!(profile.0.handle, "alice.test");
    assert_eq!(profile.0.displayName.as_deref(), Some("Alice"));

    let timeline = client.get_timeline(Some(10), None).unwrap();
    assert!(timeline.feed.is_empty());

    let post = client
        .create_post("Hello AT Protocol!", Some("2026-12-04T00:00:00Z"))
        .unwrap();
    assert_eq!(post.uri, "at://did:plc:alice/app.bsky.feed.post/3k2post");
    assert_eq!(
        post.cid,
        "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let thread = client
        .get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post", Some(3))
        .unwrap();
    match thread.thread {
        lexicon::app_bsky_feed_getPostThread__defs_main_output_schema_properties_thread::app_bsky_feed_defs_notFoundPost(
            not_found,
        ) => {
            assert!(not_found.notFound);
            assert_eq!(
                not_found.uri,
                "at://did:plc:alice/app.bsky.feed.post/3k2post"
            );
        }
        other => panic!("unexpected thread variant: {other:?}"),
    }

    let bad_profile = client.get_profile("invalid-profile.test").unwrap_err();
    assert_response_shape(
        &bad_profile,
        "app.bsky.actor.getProfile",
        ResponseKind::Schema,
    );

    let anon = AtprotoClient::new(&server.endpoint).unwrap();
    let resolved = anon
        .call(
            "com.atproto.identity.resolveHandle",
            Some(JsonValue::Obj(vec![(
                "handle".to_owned(),
                JsonValue::Str("alice.test".to_owned()),
            )])),
            None,
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &necoherence::semantic_codegen_runtime::encode_json(&resolved).unwrap()
        )
        .unwrap()["did"],
        "did:plc:alice"
    );

    let mut recipe_inputs = GoalInputs::new();
    recipe_inputs.insert(
        RecipeId::ProfileCurrentWithLogin,
        "login.input",
        GoalInput::ComAtprotoServerCreateSessionDefsMainInputSchema(
            lexicon::com_atproto_server_createSession__defs_main_input_schema {
                identifier: "alice.test".into(),
                password: "app-password".into(),
                allowTakendown: None,
                authFactorToken: None,
                extras: Vec::new(),
            },
        ),
    );
    let mut recipe_client = AtprotoClient::new(&server.endpoint).unwrap();
    let recipe_out = recipe_client
        .run_recipe(RecipeId::ProfileCurrentWithLogin, recipe_inputs)
        .unwrap();
    assert!(matches!(recipe_out.value, GoalValue::ProfileCurrent(_)));

    let mut bad_login = AtprotoClient::new(&server.endpoint).unwrap();
    assert!(matches!(
        bad_login.login("alice.test", "bad-password"),
        Err(ClientFailure::Sdk(_))
    ));

    let requests = server.observed.lock().unwrap();
    assert_eq!(requests[0].method, "POST");
    assert_eq!(requests[0].authorization, None);
    assert_eq!(requests[1].method, "GET");
    assert_eq!(
        requests[1].authorization.as_deref(),
        Some("Bearer access-tok")
    );
    assert_eq!(
        requests[2].authorization.as_deref(),
        Some("Bearer access-tok")
    );
    assert!(requests[2].target.contains("limit=10"));
    assert_eq!(
        requests[3].authorization.as_deref(),
        Some("Bearer access-tok")
    );
    assert!(requests[3].body.contains("Hello AT Protocol!"));
}

fn json_headers(content_type: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("Content-Type".to_owned(), content_type.to_owned())])
}

fn source_chain_contains<E: Error + 'static>(err: &dyn Error) -> bool {
    let mut cursor = err.source();
    while let Some(cause) = cursor {
        if cause.is::<E>() {
            return true;
        }
        cursor = cause.source();
    }
    false
}

fn find_wire_failure<'a>(err: &'a (dyn Error + 'static)) -> Option<&'a WireFailure> {
    let mut cursor = Some(err);
    while let Some(cause) = cursor {
        if let Some(wire) = cause.downcast_ref::<WireFailure>() {
            return Some(wire);
        }
        cursor = cause.source();
    }
    None
}

fn assert_response_shape<'a>(
    failure: &'a ClientFailure,
    expected_op: &str,
    expected_kind: ResponseKind,
) -> &'a ResponseShapeFailure {
    assert_eq!(
        failure.session_kind(),
        Some(ClientSessionFailureKind::Schema)
    );
    let ClientFailure::ResponseShape(shape) = failure else {
        panic!("expected ClientFailure::ResponseShape, got {failure:?}");
    };
    assert_eq!(shape.operation(), expected_op);
    assert_eq!(shape.kind(), expected_kind);
    shape
}

fn op_input_args(op: &str) -> (Option<JsonValue>, Option<JsonValue>) {
    match op {
        "app.bsky.actor.getProfile" => (
            Some(JsonValue::Obj(vec![(
                "actor".into(),
                JsonValue::Str("alice.test".into()),
            )])),
            None,
        ),
        "app.bsky.feed.getTimeline" => (None, None),
        "com.atproto.repo.createRecord" => (
            None,
            Some(JsonValue::Obj(vec![
                ("repo".into(), JsonValue::Str("did:plc:alice".into())),
                (
                    "collection".into(),
                    JsonValue::Str("app.bsky.feed.post".into()),
                ),
                (
                    "record".into(),
                    JsonValue::Obj(vec![
                        ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                        ("text".into(), JsonValue::Str("hello".into())),
                        (
                            "createdAt".into(),
                            JsonValue::Str("2026-12-04T00:00:00Z".into()),
                        ),
                    ]),
                ),
            ])),
        ),
        "app.bsky.feed.getPostThread" => (
            Some(JsonValue::Obj(vec![(
                "uri".into(),
                JsonValue::Str("at://did:plc:alice/app.bsky.feed.post/3k2post".into()),
            )])),
            None,
        ),
        other => panic!("unexpected op {other}"),
    }
}

fn run_typed_op_err(
    client: &AtprotoClient,
    op: &str,
    executor: &mut dyn OperationExecutor,
) -> ClientFailure {
    match op {
        "app.bsky.actor.getProfile" => client
            .get_profile_with_executor("alice.test", executor)
            .unwrap_err(),
        "app.bsky.feed.getTimeline" => client
            .get_timeline_with_executor(None, None, executor)
            .unwrap_err(),
        "com.atproto.repo.createRecord" => client
            .create_post_with_executor("hello", Some("2026-12-04T00:00:00Z"), executor)
            .unwrap_err(),
        "app.bsky.feed.getPostThread" => client
            .get_post_thread_with_executor(
                "at://did:plc:alice/app.bsky.feed.post/3k2post",
                None,
                executor,
            )
            .unwrap_err(),
        other => panic!("unexpected op {other}"),
    }
}

fn sdk_execute(
    op: &'static str,
    role: RouteRole,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<neco_atproto::OperationResponse, neco_atproto::SdkFailure> {
    let sdk = Client::new().unwrap();
    let stored = StoredSession::bearer(
        Did::new("did:plc:alice").unwrap(),
        neco_atproto::HttpUrl::parse("https://pds.example").unwrap(),
        "access-tok".into(),
        None,
    )
    .unwrap();
    let (mut executor, _) = MockExecutor::new(vec![mock_response(200, headers, body)]);
    let route = RouteSelection::new("https://pds.example", role).unwrap();
    let mut cx = match role {
        RouteRole::PdsRepository | RouteRole::PdsAccount | RouteRole::PdsAccountGateway => {
            ExecutionContext::bearer(route, &mut executor, &stored).unwrap()
        }
        _ => ExecutionContext::anonymous(route, &mut executor).unwrap(),
    };
    let input = match op {
        "app.bsky.actor.getProfile" => OperationInput {
            parameters: JsonValue::Obj(vec![("actor".into(), JsonValue::Str("alice.test".into()))]),
            body: InputBody::Empty,
        },
        "app.bsky.feed.getTimeline" => OperationInput {
            parameters: JsonValue::Obj(Vec::new()),
            body: InputBody::Empty,
        },
        "com.atproto.repo.createRecord" => OperationInput {
            parameters: JsonValue::Obj(Vec::new()),
            body: InputBody::Json(JsonValue::Obj(vec![
                ("repo".into(), JsonValue::Str("did:plc:alice".into())),
                (
                    "collection".into(),
                    JsonValue::Str("app.bsky.feed.post".into()),
                ),
                (
                    "record".into(),
                    JsonValue::Obj(vec![
                        ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                        ("text".into(), JsonValue::Str("hello".into())),
                        (
                            "createdAt".into(),
                            JsonValue::Str("2026-12-04T00:00:00Z".into()),
                        ),
                    ]),
                ),
            ])),
        },
        "app.bsky.feed.getPostThread" => OperationInput {
            parameters: JsonValue::Obj(vec![(
                "uri".into(),
                JsonValue::Str("at://did:plc:alice/app.bsky.feed.post/3k2post".into()),
            )]),
            body: InputBody::Empty,
        },
        "com.atproto.sync.getRepo" => OperationInput {
            parameters: JsonValue::Obj(vec![(
                "did".into(),
                JsonValue::Str("did:plc:alice".into()),
            )]),
            body: InputBody::Empty,
        },
        _ => OperationInput {
            parameters: JsonValue::Obj(Vec::new()),
            body: InputBody::Empty,
        },
    };
    sdk.execute(OperationSelection::Lexicon(op), input, &mut cx)
}

#[test]
fn ri1_to_ri5_reject_schema_syntax_utf8_content_type_and_duplicate_keys_across_all_paths() {
    let client = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:alice", "alice.test", "access-tok");
    let typed_ops = [
        (
            "app.bsky.actor.getProfile",
            RouteRole::PublicAppView,
            "/did",
        ),
        (
            "app.bsky.feed.getTimeline",
            RouteRole::PdsAccountGateway,
            "/feed",
        ),
        (
            "com.atproto.repo.createRecord",
            RouteRole::PdsRepository,
            "/cid",
        ),
        (
            "app.bsky.feed.getPostThread",
            RouteRole::PublicAppView,
            "/thread",
        ),
    ];

    for (op, role, expected_field) in typed_ops {
        let (call_params, call_body) = op_input_args(op);
        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            b"{}".to_vec(),
        )]);
        let err = run_typed_op_err(&client, op, &mut ex);
        let shape = assert_response_shape(&err, op, ResponseKind::Schema);
        let wire = find_wire_failure(shape).expect("WireFailure in source chain");
        assert_eq!(wire.field, expected_field);
        assert_eq!(wire.condition, "required");
        assert!(source_chain_contains::<AdapterRuntimeFailure>(shape));

        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            b"{}".to_vec(),
        )]);
        let call_err = client
            .call_with_executor(op, call_params.clone(), call_body.clone(), &mut ex)
            .unwrap_err();
        assert_response_shape(&call_err, op, ResponseKind::Schema);

        let sdk_err = sdk_execute(op, role, json_headers("application/json"), b"{}".to_vec())
            .err()
            .expect("sdk schema failure");
        assert_eq!(sdk_err.kind, SdkFailureKind::Wire);
        assert!(matches!(
            sdk_err.cause(),
            SdkCause::Wire(w) if w.response_kind() == Some(ResponseKind::Schema) && w.field == expected_field
        ));

        for bad_json in [&b"{\"broken\":"[..], &b""[..]] {
            let (mut ex, _) = MockExecutor::new(vec![mock_response(
                200,
                json_headers("application/json"),
                bad_json.to_vec(),
            )]);
            let err = run_typed_op_err(&client, op, &mut ex);
            let shape = assert_response_shape(&err, op, ResponseKind::Syntax);
            assert!(source_chain_contains::<JsonSyntaxFailure>(shape));

            let (mut ex, _) = MockExecutor::new(vec![mock_response(
                200,
                json_headers("application/json"),
                bad_json.to_vec(),
            )]);
            let call_err = client
                .call_with_executor(op, call_params.clone(), call_body.clone(), &mut ex)
                .unwrap_err();
            let call_shape = assert_response_shape(&call_err, op, ResponseKind::Syntax);
            assert!(source_chain_contains::<JsonSyntaxFailure>(call_shape));

            let sdk_err = sdk_execute(
                op,
                role,
                json_headers("application/json"),
                bad_json.to_vec(),
            )
            .err()
            .expect("sdk syntax failure");
            assert!(matches!(
                sdk_err.cause(),
                SdkCause::Wire(w) if w.response_kind() == Some(ResponseKind::Syntax)
            ));
        }

        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            vec![0xff, 0xfe],
        )]);
        let err = run_typed_op_err(&client, op, &mut ex);
        let shape = assert_response_shape(&err, op, ResponseKind::Utf8);
        assert!(source_chain_contains::<Utf8Error>(shape));

        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            vec![0xff, 0xfe],
        )]);
        let call_err = client
            .call_with_executor(op, call_params.clone(), call_body.clone(), &mut ex)
            .unwrap_err();
        let call_shape = assert_response_shape(&call_err, op, ResponseKind::Utf8);
        assert!(source_chain_contains::<Utf8Error>(call_shape));

        for bad_ct in ["text/html", "application/json; charset=iso-8859-1"] {
            let (mut ex, _) = MockExecutor::new(vec![mock_response(
                200,
                json_headers(bad_ct),
                b"{}".to_vec(),
            )]);
            let err = run_typed_op_err(&client, op, &mut ex);
            assert_response_shape(&err, op, ResponseKind::ContentType);

            let (mut ex, _) = MockExecutor::new(vec![mock_response(
                200,
                json_headers(bad_ct),
                b"{}".to_vec(),
            )]);
            let call_err = client
                .call_with_executor(op, call_params.clone(), call_body.clone(), &mut ex)
                .unwrap_err();
            assert_response_shape(&call_err, op, ResponseKind::ContentType);
        }

        let dup_body = b"{\"k\":1,\"k\":2}".to_vec();
        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            dup_body.clone(),
        )]);
        let err = run_typed_op_err(&client, op, &mut ex);
        let shape = assert_response_shape(&err, op, ResponseKind::Syntax);
        assert!(source_chain_contains::<JsonSyntaxFailure>(shape));

        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            dup_body,
        )]);
        let call_err = client
            .call_with_executor(op, call_params, call_body, &mut ex)
            .unwrap_err();
        assert_response_shape(&call_err, op, ResponseKind::Syntax);
    }

    for ok_ct in [
        "application/json; charset=utf-8",
        "Application/JSON; CHARSET=\"UTF-8\"",
        "application/json; version=1",
    ] {
        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers(ok_ct),
            br#"{"did":"did:plc:alice","handle":"alice.test"}"#.to_vec(),
        )]);
        let profile = client
            .get_profile_with_executor("alice.test", &mut ex)
            .unwrap();
        assert_eq!(profile.0.did, "did:plc:alice");

        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers(ok_ct),
            br#"{"did":"did:plc:alice","handle":"alice.test"}"#.to_vec(),
        )]);
        let call_val = client
            .call_with_executor(
                "app.bsky.actor.getProfile",
                Some(JsonValue::Obj(vec![(
                    "actor".into(),
                    JsonValue::Str("alice.test".into()),
                )])),
                None,
                &mut ex,
            )
            .unwrap()
            .unwrap();
        assert!(matches!(call_val, JsonValue::Obj(_)));
    }
}

#[test]
fn ri6_preserves_exact_integers_beyond_2_pow_53_across_integer_operations() {
    let client = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:alice", "alice.test", "access-tok");
    let exact_big = 9_007_199_254_740_993_i64;
    let exact_prev = 9_007_199_254_740_992_i64;

    let profile_body =
        br#"{"did":"did:plc:alice","handle":"alice.test","followersCount":9007199254740993}"#;
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        profile_body.to_vec(),
    )]);
    let profile = client
        .get_profile_with_executor("alice.test", &mut ex)
        .unwrap();
    assert_eq!(profile.0.followersCount, Some(Integer::from_i64(exact_big)));
    assert_ne!(
        profile.0.followersCount,
        Some(Integer::from_i64(exact_prev))
    );

    let post_json = r#"{"uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","author":{"did":"did:plc:alice","handle":"alice.test"},"record":{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2026-12-04T00:00:00Z"},"likeCount":9007199254740993,"indexedAt":"2026-12-04T00:00:00Z"}"#;
    let timeline_body = format!(r#"{{"feed":[{{"post":{post_json}}}]}}"#);
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        timeline_body.into_bytes(),
    )]);
    let timeline = client
        .get_timeline_with_executor(None, None, &mut ex)
        .unwrap();
    assert_eq!(
        timeline.feed[0].post.likeCount,
        Some(Integer::from_i64(exact_big))
    );

    let thread_body = format!(
        r#"{{"thread":{{"$type":"app.bsky.feed.defs#threadViewPost","post":{post_json}}}}}"#
    );
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        thread_body.into_bytes(),
    )]);
    let thread = client
        .get_post_thread_with_executor(
            "at://did:plc:alice/app.bsky.feed.post/3k2post",
            None,
            &mut ex,
        )
        .unwrap();
    let lexicon::app_bsky_feed_getPostThread__defs_main_output_schema_properties_thread::app_bsky_feed_defs_threadViewPost(view) =
        thread.thread
    else {
        panic!("expected threadViewPost");
    };
    assert_eq!(view.post.likeCount, Some(Integer::from_i64(exact_big)));
}

#[test]
fn ri7_typed_generic_call_and_sdk_project_derive_same_values() {
    let client = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:alice", "alice.test", "access-tok");
    let sdk = Client::new().unwrap();
    let cx = neco_atproto::initialize_lexicon().unwrap();
    let wire_cx = cx.wire_context().unwrap();

    let profile_body = br#"{"did":"did:plc:alice","handle":"alice.test","displayName":"Alice","followersCount":9007199254740993}"#;
    let (mut ex1, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        profile_body.to_vec(),
    )]);
    let (mut ex2, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        profile_body.to_vec(),
    )]);
    let typed_profile = client
        .get_profile_with_executor("alice.test", &mut ex1)
        .unwrap();
    let call_profile = client
        .call_with_executor(
            "app.bsky.actor.getProfile",
            Some(JsonValue::Obj(vec![(
                "actor".into(),
                JsonValue::Str("alice.test".into()),
            )])),
            None,
            &mut ex2,
        )
        .unwrap()
        .unwrap();
    let sdk_resp = sdk_execute(
        "app.bsky.actor.getProfile",
        RouteRole::PublicAppView,
        json_headers("application/json"),
        profile_body.to_vec(),
    )
    .unwrap();
    let sdk_profile: lexicon::app_bsky_actor_getProfile__defs_main_output_schema =
        sdk.project(sdk_resp, adapter::extract).unwrap().output;
    assert_eq!(typed_profile, sdk_profile);
    assert_eq!(
        lexicon::encode_value(&wire_cx, &typed_profile).unwrap(),
        call_profile
    );

    let timeline_body = br#"{"feed":[]}"#;
    let (mut ex1, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        timeline_body.to_vec(),
    )]);
    let (mut ex2, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        timeline_body.to_vec(),
    )]);
    let typed_timeline = client
        .get_timeline_with_executor(None, None, &mut ex1)
        .unwrap();
    let call_timeline = client
        .call_with_executor("app.bsky.feed.getTimeline", None, None, &mut ex2)
        .unwrap()
        .unwrap();
    let sdk_resp = sdk_execute(
        "app.bsky.feed.getTimeline",
        RouteRole::PdsAccountGateway,
        json_headers("application/json"),
        timeline_body.to_vec(),
    )
    .unwrap();
    let sdk_timeline: lexicon::app_bsky_feed_getTimeline__defs_main_output_schema =
        sdk.project(sdk_resp, adapter::extract).unwrap().output;
    assert_eq!(typed_timeline, sdk_timeline);
    assert_eq!(
        lexicon::encode_value(&wire_cx, &typed_timeline).unwrap(),
        call_timeline
    );

    let create_body = br#"{"uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","cid":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
    let (mut ex1, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        create_body.to_vec(),
    )]);
    let (mut ex2, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        create_body.to_vec(),
    )]);
    let typed_post = client
        .create_post_with_executor("hello", Some("2026-12-04T00:00:00Z"), &mut ex1)
        .unwrap();
    let call_post = client
        .call_with_executor(
            "com.atproto.repo.createRecord",
            None,
            Some(JsonValue::Obj(vec![
                ("repo".into(), JsonValue::Str("did:plc:alice".into())),
                (
                    "collection".into(),
                    JsonValue::Str("app.bsky.feed.post".into()),
                ),
                (
                    "record".into(),
                    JsonValue::Obj(vec![
                        ("$type".into(), JsonValue::Str("app.bsky.feed.post".into())),
                        ("text".into(), JsonValue::Str("hello".into())),
                        (
                            "createdAt".into(),
                            JsonValue::Str("2026-12-04T00:00:00Z".into()),
                        ),
                    ]),
                ),
            ])),
            &mut ex2,
        )
        .unwrap()
        .unwrap();
    let sdk_resp = sdk_execute(
        "com.atproto.repo.createRecord",
        RouteRole::PdsRepository,
        json_headers("application/json"),
        create_body.to_vec(),
    )
    .unwrap();
    let sdk_post: lexicon::com_atproto_repo_createRecord__defs_main_output_schema =
        sdk.project(sdk_resp, adapter::extract).unwrap().output;
    assert_eq!(typed_post, sdk_post);
    assert_eq!(
        lexicon::encode_value(&wire_cx, &typed_post).unwrap(),
        call_post
    );

    let thread_body = br#"{"thread":{"$type":"app.bsky.feed.defs#notFoundPost","uri":"at://did:plc:alice/app.bsky.feed.post/3k2post","notFound":true}}"#;
    let (mut ex1, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        thread_body.to_vec(),
    )]);
    let (mut ex2, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        thread_body.to_vec(),
    )]);
    let typed_thread = client
        .get_post_thread_with_executor(
            "at://did:plc:alice/app.bsky.feed.post/3k2post",
            None,
            &mut ex1,
        )
        .unwrap();
    let call_thread = client
        .call_with_executor(
            "app.bsky.feed.getPostThread",
            Some(JsonValue::Obj(vec![(
                "uri".into(),
                JsonValue::Str("at://did:plc:alice/app.bsky.feed.post/3k2post".into()),
            )])),
            None,
            &mut ex2,
        )
        .unwrap()
        .unwrap();
    let sdk_resp = sdk_execute(
        "app.bsky.feed.getPostThread",
        RouteRole::PublicAppView,
        json_headers("application/json"),
        thread_body.to_vec(),
    )
    .unwrap();
    let sdk_thread: lexicon::app_bsky_feed_getPostThread__defs_main_output_schema =
        sdk.project(sdk_resp, adapter::extract).unwrap().output;
    assert_eq!(typed_thread, sdk_thread);
    assert_eq!(
        lexicon::encode_value(&wire_cx, &typed_thread).unwrap(),
        call_thread
    );
}

#[test]
fn ri9_ri10_ri11_non_2xx_unit_raw_body_and_createsession_content_type() {
    let client = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:alice", "alice.test", "access-tok");

    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        400,
        json_headers("application/json"),
        br#"{"error":"InvalidRequest","message":"bad actor"}"#.to_vec(),
    )]);
    let err = client
        .get_profile_with_executor("alice.test", &mut ex)
        .unwrap_err();
    assert_eq!(err.session_kind(), Some(ClientSessionFailureKind::Status));
    let ClientFailure::Sdk(sdk_err) = err else {
        panic!("expected ClientFailure::Sdk");
    };
    assert_eq!(sdk_err.kind, SdkFailureKind::UnknownRemote);
    let SdkCause::Xrpc(xrpc) = sdk_err.cause() else {
        panic!("expected SdkCause::Xrpc");
    };
    assert_eq!(
        xrpc.remote_error(),
        Some(("InvalidRequest", Some("bad actor")))
    );

    let cx = neco_atproto::initialize_lexicon().unwrap();
    assert!(matches!(
        neco_atproto::wire::decode_output(
            cx,
            "com.atproto.server.deleteSession",
            Some("application/json"),
            &[],
        )
        .unwrap(),
        neco_atproto::wire::WireBody::Empty
    ));
    let delete_err = neco_atproto::wire::decode_output(
        cx,
        "com.atproto.server.deleteSession",
        Some("application/json"),
        b"{\"unexpected\":true}",
    )
    .unwrap_err();
    assert_eq!(delete_err.response_kind(), Some(ResponseKind::Schema));

    let prefs_body = JsonValue::Obj(vec![("preferences".into(), JsonValue::Arr(Vec::new()))]);
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        Vec::new(),
    )]);
    assert_eq!(
        client
            .call_with_executor(
                "app.bsky.actor.putPreferences",
                None,
                Some(prefs_body.clone()),
                &mut ex
            )
            .unwrap(),
        None
    );

    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        b"{\"unexpected\":true}".to_vec(),
    )]);
    let unit_err = client
        .call_with_executor(
            "app.bsky.actor.putPreferences",
            None,
            Some(prefs_body),
            &mut ex,
        )
        .unwrap_err();
    assert_response_shape(
        &unit_err,
        "app.bsky.actor.putPreferences",
        ResponseKind::Schema,
    );

    let mismatch = sdk_execute(
        "com.atproto.sync.getRepo",
        RouteRole::PdsPublic,
        json_headers("application/json"),
        vec![1, 2, 3],
    )
    .err()
    .expect("sdk content_type mismatch");
    assert_eq!(mismatch.kind, SdkFailureKind::Wire);
    assert!(matches!(
        mismatch.cause(),
        SdkCause::Wire(w) if w.response_kind() == Some(ResponseKind::ContentType)
    ));

    let sdk = Client::new().unwrap();
    let car_bytes = vec![0x3a, 0xa2, 0x65, 0x72, 0x6f, 0x6f, 0x74, 0x73, 0x80];
    let ok_repo = sdk_execute(
        "com.atproto.sync.getRepo",
        RouteRole::PdsPublic,
        json_headers("application/vnd.ipld.car"),
        car_bytes.clone(),
    )
    .unwrap();
    let binary = sdk.project_binary(ok_repo).unwrap();
    assert_eq!(binary.output.media_type, "application/vnd.ipld.car");
    assert_eq!(binary.output.bytes, car_bytes);

    let mut unauth = AtprotoClient::new("https://pds.example").unwrap();
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("text/html"),
        br#"{"did":"did:plc:alice","handle":"alice.test","accessJwt":"a"}"#.to_vec(),
    )]);
    let err = unauth
        .login_with_executor("alice.test", "secret", &mut ex)
        .unwrap_err();
    assert_response_shape(
        &err,
        "com.atproto.server.createSession",
        ResponseKind::ContentType,
    );
    assert!(unauth.session().is_none());

    let mut authed = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:existing", "existing.test", "old-jwt");
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("text/html"),
        br#"{"did":"did:plc:alice","handle":"alice.test","accessJwt":"new-jwt"}"#.to_vec(),
    )]);
    let err = authed
        .login_with_executor("alice.test", "secret", &mut ex)
        .unwrap_err();
    assert_response_shape(
        &err,
        "com.atproto.server.createSession",
        ResponseKind::ContentType,
    );
    assert_eq!(authed.session().unwrap().did, "did:plc:existing");
}

#[test]
fn ri12_strict_decode_does_not_materialize_output_defaults_in_get_preferences() {
    let client = AtprotoClient::new("https://pds.example")
        .unwrap()
        .with_bearer("did:plc:alice", "alice.test", "access-tok");
    let sdk = Client::new().unwrap();

    for (payload, expected_path) in [
        (
            br#"{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref"}]}"#.as_slice(),
            "/preferences/0/enabled",
        ),
        (
            br#"{"preferences":[{"$type":"app.bsky.actor.defs#bskyAppStatePref","nuxs":[{"id":"nux1"}]}]}"#.as_slice(),
            "/preferences/0/nuxs/0/completed",
        ),
    ] {
        let payload = payload.to_vec();
        let (mut ex, _) = MockExecutor::new(vec![mock_response(
            200,
            json_headers("application/json"),
            payload.clone(),
        )]);
        let err = client
            .call_with_executor("app.bsky.actor.getPreferences", None, None, &mut ex)
            .unwrap_err();
        let shape = assert_response_shape(&err, "app.bsky.actor.getPreferences", ResponseKind::Schema);
        let wire = find_wire_failure(shape).expect("WireFailure");
        assert_eq!(wire.field, expected_path);
        assert!(matches!(
            wire.source().and_then(|s| s.downcast_ref::<AdapterRuntimeFailure>()),
            Some(AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
                ValidationFailure::Value(v)
            ))) if v.condition == ValueCondition::MissingRequired
        ));

        let sdk_err = sdk_execute(
            "app.bsky.actor.getPreferences",
            RouteRole::PdsAccountGateway,
            json_headers("application/json"),
            payload,
        )
        .err()
        .expect("sdk missing required field");
        assert!(matches!(
            sdk_err.cause(),
            SdkCause::Wire(w) if w.response_kind() == Some(ResponseKind::Schema) && w.field == expected_path
        ));
    }

    let optional_omitted = br#"{"preferences":[
        {"$type":"app.bsky.actor.defs#feedViewPref","feed":"home"},
        {"$type":"app.bsky.actor.defs#mutedWordsPref","items":[{"value":"spam","targets":["content"]}]},
        {"$type":"app.bsky.actor.defs#verificationPrefs"},
        {"$type":"app.bsky.actor.defs#liveEventPreferences"}
    ]}"#;
    let (mut ex, _) = MockExecutor::new(vec![mock_response(
        200,
        json_headers("application/json"),
        optional_omitted.to_vec(),
    )]);
    let call_prefs = client
        .call_with_executor("app.bsky.actor.getPreferences", None, None, &mut ex)
        .unwrap()
        .unwrap();
    let JsonValue::Obj(ref fields) = call_prefs else {
        panic!("expected object");
    };
    let Some((_, JsonValue::Arr(prefs))) = fields.iter().find(|(k, _)| k == "preferences") else {
        panic!("expected preferences array");
    };
    assert_eq!(prefs.len(), 4);
    for (item, omitted_key) in [
        (&prefs[0], "hideRepliesByUnfollowed"),
        (&prefs[2], "hideBadges"),
        (&prefs[3], "hideAllFeeds"),
    ] {
        let JsonValue::Obj(obj) = item else {
            panic!("expected pref object");
        };
        assert!(!obj.iter().any(|(k, _)| k == omitted_key));
    }

    let sdk_resp = sdk_execute(
        "app.bsky.actor.getPreferences",
        RouteRole::PdsAccountGateway,
        json_headers("application/json"),
        optional_omitted.to_vec(),
    )
    .unwrap();
    let typed_prefs: lexicon::app_bsky_actor_getPreferences__defs_main_output_schema =
        sdk.project(sdk_resp, adapter::extract).unwrap().output;
    let prefs_vec = typed_prefs.preferences.0;
    assert!(matches!(
        &prefs_vec[0],
        lexicon::app_bsky_actor_defs_preferences__defs_preferences_items::app_bsky_actor_defs_feedViewPref(pref)
        if pref.hideRepliesByUnfollowed.is_none()
    ));
    assert!(matches!(
        &prefs_vec[1],
        lexicon::app_bsky_actor_defs_preferences__defs_preferences_items::app_bsky_actor_defs_mutedWordsPref(pref)
        if pref.items.len() == 1 && pref.items[0].actorTarget.is_none()
    ));
    assert!(matches!(
        &prefs_vec[2],
        lexicon::app_bsky_actor_defs_preferences__defs_preferences_items::app_bsky_actor_defs_verificationPrefs(pref)
        if pref.hideBadges.is_none()
    ));
    assert!(matches!(
        &prefs_vec[3],
        lexicon::app_bsky_actor_defs_preferences__defs_preferences_items::app_bsky_actor_defs_liveEventPreferences(pref)
        if pref.hideAllFeeds.is_none()
    ));
}
