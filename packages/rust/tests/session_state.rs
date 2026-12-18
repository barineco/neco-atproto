// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

mod support;

use neco_atproto::{
    credentials::StoredSession,
    goals::{GoalInput, GoalInputs, GoalValue, RecipeId},
    lexicon,
    refresh_exchange::{
        ExchangeOperation, NotSentCause, NotSentFailure, RefreshExchange, UnknownCause,
        UnknownFailure,
    },
    AtprotoClient, ClientFailure, ClientSessionFailureKind, Session,
};
use neco_atproto_core::Did;
use neco_atproto_xrpc::{
    instruction_digest, CausalIdentity, ExecutionFailure, OperationExecution, OperationExecutor,
};
use necoherence::network_effect::{
    observe_start, prepare, send_command, AttemptIdentity, AttemptInput, CommandStep, EffectStatus,
    HostConfiguration, HostFailure, HostStage, HttpWireInstruction, NetworkHostFailure,
    NetworkState, NetworkStep, PrepareStep, StartObservation, UnknownEffectReason,
};
use necoherence::request_progression::RequestIdentity;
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
use support::{mock_response, MockExecutor};

struct ConnectFailExecutor {
    endpoint: String,
    calls: usize,
}

impl ConnectFailExecutor {
    fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_owned(),
            calls: 0,
        }
    }
}

impl OperationExecutor for ConnectFailExecutor {
    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn execute(
        &mut self,
        operation_id: &str,
        instruction: HttpWireInstruction,
    ) -> Result<OperationExecution, ExecutionFailure> {
        self.calls += 1;
        let attempt = AttemptIdentity {
            logical: RequestIdentity {
                kind: operation_id.to_owned(),
                provenance: "session-state-connect-fail@1".to_owned(),
                revision: 0u8.into(),
            },
            ordinal: 0u8.into(),
        };
        let configuration = HostConfiguration {
            request_body_limit: 16_777_216u64.into(),
            response_body_limit: 16_777_216u64.into(),
            cancellation: None,
            monotonic_clock: None,
        };
        let input = AttemptInput {
            attempt: attempt.clone(),
            instruction: instruction.clone(),
            deadline: None,
            configuration: configuration.clone(),
        };
        let (state, prepared) = match prepare(NetworkState::default(), Arc::new(input)) {
            PrepareStep::Prepared(state, prepared) => (state, prepared),
            PrepareStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
        };
        let (state, _) = match send_command(state, prepared.clone()) {
            CommandStep::CommandReady(state, command) => (state, command),
            CommandStep::Rejected(_, failure) => return Err(ExecutionFailure::Reducer(failure)),
        };
        match observe_start(
            state,
            prepared,
            StartObservation::StartFailed {
                failure: NetworkHostFailure {
                    attempt: attempt.clone(),
                    stage: HostStage::Start,
                    configuration,
                    cause: HostFailure::ExecutionStartFailed,
                },
                effect: EffectStatus::Unknown {
                    reason: UnknownEffectReason::HostFailure,
                },
            },
        ) {
            NetworkStep::Terminal(state, settled) => Ok(OperationExecution {
                ledger_record_count: necoherence::network_effect::network_attempts(&state).len(),
                issued_command_count: 1,
                causal_identity: CausalIdentity {
                    attempt,
                    instruction_digest: instruction_digest(&instruction)?,
                    handle: None,
                },
                state,
                terminal: settled.terminal,
            }),
            NetworkStep::Rejected(_, failure) => Err(ExecutionFailure::Reducer(failure)),
            _ => Err(ExecutionFailure::UnexpectedStep),
        }
    }
}

type ObservedRequest = (String, String, Option<String>);

struct MockHttpServer {
    endpoint: String,
    observed: Arc<Mutex<Vec<ObservedRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start(
        responder: impl FnMut(&str, &str, Option<&str>) -> (u16, &'static str, String) + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let observed = Arc::new(Mutex::new(Vec::new()));
        let obs_clone = Arc::clone(&observed);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let mut responder = responder;
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(5)))
                            .unwrap();
                        let mut buf = [0u8; 4096];
                        let mut raw = Vec::new();
                        let header_end = loop {
                            let n = stream.read(&mut buf).unwrap();
                            if n == 0 {
                                break 0;
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos;
                            }
                        };
                        if header_end == 0 && raw.is_empty() {
                            continue;
                        }
                        let head = String::from_utf8_lossy(&raw[..header_end]);
                        let mut lines = head.lines();
                        let first = lines.next().unwrap_or("");
                        let mut parts = first.split_whitespace();
                        let method = parts.next().unwrap_or("").to_owned();
                        let target = parts.next().unwrap_or("").to_owned();
                        let mut auth = None;
                        let mut len = 0usize;
                        for line in lines {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("authorization") {
                                    auth = Some(v.trim().to_owned());
                                } else if k.eq_ignore_ascii_case("content-length") {
                                    len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        let body_start = header_end + 4;
                        while raw.len() < body_start + len {
                            let n = stream.read(&mut buf).unwrap();
                            if n == 0 {
                                break;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        }
                        let (status, ctype, body) = responder(&method, &target, auth.as_deref());
                        obs_clone.lock().unwrap().push((method, target, auth));
                        let wire = format!(
                            "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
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
        Self {
            endpoint,
            observed,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn stored_bearer(endpoint: &str, access: &str, refresh: Option<&str>) -> StoredSession {
    StoredSession::bearer(
        Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
        neco_atproto::HttpUrl::parse(endpoint).unwrap(),
        access.to_owned(),
        refresh.map(str::to_owned),
    )
    .unwrap()
}

#[test]
fn transitions() {
    let endpoint = "https://pds.example";
    let mut client = AtprotoClient::new(endpoint).unwrap();
    let (mut noop, noop_requests) = MockExecutor::new(vec![]);
    assert_eq!(
        client.refresh_session_exchange_with(&mut noop).map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::MissingCredential,
        })
    );
    assert_eq!(noop_requests.lock().len(), 0);

    client = client.with_bearer("did:plc:abcdefghijklmnopqrstuvwx", "alice.test", "acc-0");
    assert!(client.session().is_some());
    assert_eq!(
        client.refresh_session_exchange_with(&mut noop).map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::MissingCredential,
        })
    );
    assert_eq!(
        client.delete_session_exchange_with(&mut noop),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::DeleteSession,
            cause: NotSentCause::MissingCredential,
        })
    );
    assert_eq!(noop_requests.lock().len(), 0);

    client = client.without_session();
    assert!(client.session().is_none());

    client = client.restore_session(stored_bearer(endpoint, "acc-1", Some("ref-1")));
    let (mut refresh_exec, refresh_reqs) = MockExecutor::new(vec![
        mock_response(
            200,
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"acc-2","refreshJwt":"ref-2"}"#,
        ),
        mock_response(
            400,
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            br#"{"error":"ExpiredToken"}"#,
        ),
    ]);
    let RefreshExchange::Accepted(refreshed) =
        client.refresh_session_exchange_with(&mut refresh_exec)
    else {
        panic!("expected Accepted");
    };
    assert_eq!(refreshed.access_jwt, "acc-2");
    assert!(!refreshed.has_refresh());

    let rejected = client.refresh_session_exchange_with(&mut refresh_exec);
    assert!(matches!(rejected, RefreshExchange::Rejected(_)));
    assert_eq!(
        refresh_reqs.lock()[1].headers["Authorization"],
        "Bearer ref-2"
    );

    assert_eq!(
        client
            .refresh_session_exchange_with(&mut refresh_exec)
            .map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::RefreshConsumed,
        })
    );
    assert_eq!(
        client.delete_session_exchange_with(&mut refresh_exec),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::DeleteSession,
            cause: NotSentCause::RefreshConsumed,
        })
    );
    assert_eq!(refresh_reqs.lock().len(), 2);

    client = client.restore_session(stored_bearer(endpoint, "acc-3", Some("ref-3")));
    let (mut del_exec, del_reqs) =
        MockExecutor::new(vec![mock_response(200, BTreeMap::new(), b"")]);
    assert_eq!(
        client.delete_session_exchange_with(&mut del_exec),
        RefreshExchange::Accepted(())
    );
    assert_eq!(del_reqs.lock()[0].headers["Authorization"], "Bearer ref-3");
    assert!(client.session().is_none());
}

#[test]
fn send_time() {
    let endpoint = "https://pds.example";
    let mut client = AtprotoClient::new(endpoint)
        .unwrap()
        .restore_session(stored_bearer(endpoint, "acc-1", Some("ref-1")));

    let mut connect_fail = ConnectFailExecutor::new(endpoint);
    assert_eq!(
        client
            .refresh_session_exchange_with(&mut connect_fail)
            .map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::ExecutionStartFailed,
        })
    );
    assert_eq!(connect_fail.calls, 1);

    let (mut exec, reqs) = MockExecutor::new(vec![mock_response(
        502,
        BTreeMap::from([("content-type".into(), "application/json".into())]),
        br#"{"error":"BadGateway"}"#,
    )]);
    assert_eq!(
        client.refresh_session_exchange_with(&mut exec).map(|_| ()),
        RefreshExchange::Unknown(UnknownFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: UnknownCause::ServerErrorStatus(502),
        })
    );
    assert_eq!(reqs.lock()[0].headers["Authorization"], "Bearer ref-1");

    assert_eq!(
        client.refresh_session_exchange_with(&mut exec).map(|_| ()),
        RefreshExchange::NotSent(NotSentFailure {
            operation: ExchangeOperation::RefreshSession,
            cause: NotSentCause::RefreshConsumed,
        })
    );
    assert_eq!(reqs.lock().len(), 1);
}

#[test]
fn serial_refresh() {
    let endpoint = "https://pds.example";
    let mut client = AtprotoClient::new(endpoint)
        .unwrap()
        .restore_session(stored_bearer(endpoint, "acc-1", Some("ref-1")));
    let (mut exec, reqs) = MockExecutor::new(vec![
        mock_response(
            200,
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"acc-2","refreshJwt":"ref-2"}"#,
        ),
        mock_response(
            200,
            BTreeMap::from([("content-type".into(), "application/json".into())]),
            br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"acc-3","refreshJwt":"ref-3"}"#,
        ),
    ]);
    let RefreshExchange::Accepted(s1) = client.refresh_session_exchange_with(&mut exec) else {
        panic!("first refresh must succeed");
    };
    assert_eq!(s1.access_jwt, "acc-2");
    let RefreshExchange::Accepted(s2) = client.refresh_session_exchange_with(&mut exec) else {
        panic!("second refresh must succeed");
    };
    assert_eq!(s2.access_jwt, "acc-3");
    let recorded = reqs.lock();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].headers["Authorization"], "Bearer ref-1");
    assert_eq!(recorded[1].headers["Authorization"], "Bearer ref-2");
}

#[test]
fn login_receiver() {
    let server = MockHttpServer::start(|_method, target, _auth| {
        if target.starts_with("/xrpc/com.atproto.server.createSession") {
            (
                200,
                "application/json",
                r#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"login-acc","refreshJwt":"login-ref"}"#.into(),
            )
        } else {
            (
                200,
                "application/json",
                r#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test"}"#.into(),
            )
        }
    });
    let mut client = AtprotoClient::new(&server.endpoint).unwrap();
    let logged = client.login("alice.test", "secret").unwrap().clone();
    assert_eq!(logged.did, "did:plc:abcdefghijklmnopqrstuvwx");
    assert!(!logged.has_refresh());
    assert_eq!(client.session(), Some(&logged));

    let mut recipe_client = AtprotoClient::new(&server.endpoint).unwrap();
    let mut inputs = GoalInputs::new();
    inputs.insert(
        RecipeId::ProfileCurrentWithLogin,
        "login.input",
        GoalInput::ComAtprotoServerCreateSessionDefsMainInputSchema(
            lexicon::com_atproto_server_createSession__defs_main_input_schema {
                identifier: "alice.test".into(),
                password: "secret".into(),
                allowTakendown: None,
                authFactorToken: None,
                extras: Vec::new(),
            },
        ),
    );
    let outcome = recipe_client
        .run_recipe(RecipeId::ProfileCurrentWithLogin, inputs)
        .unwrap();
    assert!(matches!(outcome.value, GoalValue::ProfileCurrent(_)));
    let held = recipe_client
        .session()
        .expect("run_recipe must install session");
    assert_eq!(held.access_jwt, "login-acc");
    assert!(!held.has_refresh());
}

#[test]
fn closed_failure_kinds() {
    let names: Vec<&'static str> = ClientSessionFailureKind::ALL
        .iter()
        .map(|k| k.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "missing_session",
            "missing_refresh_token",
            "refresh_consumed",
            "refresh_via_recipe_only",
            "status",
            "schema",
            "transport",
        ]
    );

    let endpoint = "https://pds.example";
    let anon = AtprotoClient::new(endpoint).unwrap();
    assert_eq!(
        anon.create_post("blocked", None)
            .unwrap_err()
            .session_kind(),
        Some(ClientSessionFailureKind::MissingSession)
    );
    assert_eq!(
        anon.call("com.atproto.server.refreshSession", None, None)
            .unwrap_err()
            .session_kind(),
        Some(ClientSessionFailureKind::RefreshViaRecipeOnly)
    );

    let bearer = AtprotoClient::new(endpoint).unwrap().with_bearer(
        "did:plc:abcdefghijklmnopqrstuvwx",
        "alice.test",
        "acc-only",
    );
    let mut goals = bearer;
    let Err(bearer_err) = goals.run_recipe(RecipeId::SessionCurrentRefresh, GoalInputs::new())
    else {
        panic!("expected MissingRefreshToken");
    };
    assert_eq!(
        bearer_err.session_kind(),
        Some(ClientSessionFailureKind::MissingRefreshToken)
    );

    let mut consumed = AtprotoClient::new(endpoint)
        .unwrap()
        .restore_session(stored_bearer(endpoint, "acc-1", Some("ref-1")));
    let (mut exec, _) = MockExecutor::new(vec![mock_response(
        500,
        BTreeMap::from([("content-type".into(), "application/json".into())]),
        br#"{"error":"InternalServerError"}"#,
    )]);
    assert!(matches!(
        consumed.refresh_session_exchange_with(&mut exec),
        RefreshExchange::Unknown(_)
    ));
    let Err(consumed_err) = consumed.run_recipe(RecipeId::SessionCurrentRefresh, GoalInputs::new())
    else {
        panic!("expected RefreshConsumed");
    };
    assert_eq!(
        consumed_err.session_kind(),
        Some(ClientSessionFailureKind::RefreshConsumed)
    );
}

#[test]
fn restore_and_session_view() {
    let endpoint = "https://pds.example";
    let mut restored = AtprotoClient::new(endpoint)
        .unwrap()
        .restore_session(stored_bearer(
            endpoint,
            "acc-restored",
            Some("ref-restored"),
        ));
    let view: Session = restored.session().unwrap().clone();
    assert_eq!(view.did, "did:plc:abcdefghijklmnopqrstuvwx");
    assert_eq!(view.access_jwt, "acc-restored");
    assert!(!view.has_refresh());
    assert!(view.refresh_credential().is_none());

    let (mut exec, reqs) = MockExecutor::new(vec![mock_response(
        200,
        BTreeMap::from([("content-type".into(), "application/json".into())]),
        br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx","handle":"alice.test","accessJwt":"acc-next","refreshJwt":"ref-next"}"#,
    )]);
    let RefreshExchange::Accepted(after) = restored.refresh_session_exchange_with(&mut exec) else {
        panic!("restore_session must permit refresh");
    };
    assert_eq!(after.access_jwt, "acc-next");
    assert!(!after.has_refresh());
    assert_eq!(
        reqs.lock()[0].headers["Authorization"],
        "Bearer ref-restored"
    );
}

#[test]
fn refresh_via_recipe_only() {
    let server = MockHttpServer::start(|_, _, _| (500, "application/json", "{}".into()));
    let client = AtprotoClient::new(&server.endpoint)
        .unwrap()
        .restore_session(stored_bearer(&server.endpoint, "acc-1", Some("ref-1")));
    for op in [
        "com.atproto.server.refreshSession",
        "com.atproto.server.deleteSession",
    ] {
        let err = client.call(op, None, None).unwrap_err();
        assert!(matches!(err, ClientFailure::RefreshViaRecipeOnly(_)));
        assert_eq!(
            err.session_kind(),
            Some(ClientSessionFailureKind::RefreshViaRecipeOnly)
        );
    }
    assert!(server.observed.lock().unwrap().is_empty());
}
