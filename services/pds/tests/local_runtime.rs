#![allow(clippy::result_large_err)]

use std::thread;
use std::time::Duration;

use neco_atproto::{
    credentials::StoredSession,
    lexicon,
    oauth::{
        slot::{
            ConsumeOutcome, ConsumePurpose, Occupant, RefreshConsumer, RefreshGrant,
            RefreshLockGuard, SessionRevision, Versioned,
        },
        store::{NonceKey, PendingKey},
        DpopNonce, OAuthSessionStore, OAuthStoreFailure, OAuthStoredBytes,
    },
    permission::ExactJson,
    sdk, Client, ExecutionContext, RouteRole, RouteSelection, SdkFailure, TypedOperationResponse,
};
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage};
use neco_atproto_xrpc::{HttpHostAdapter, OperationExecutor};
use necoherence::network_effect::HostConfiguration;

fn host_transport(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        endpoint,
        "pds-local-runtime-test@1",
        HostConfiguration {
            request_body_limit: (16 * 1024 * 1024u64).into(),
            response_body_limit: (16 * 1024 * 1024u64).into(),
            cancellation: None,
            monotonic_clock: None,
        },
    )
}

fn anonymous(transport: &mut HttpHostAdapter, role: RouteRole) -> ExecutionContext<'_> {
    let route = RouteSelection::new(transport.endpoint(), role).expect("PDS route");
    ExecutionContext::anonymous(route, transport).expect("anonymous context")
}

fn bearer<'a>(
    transport: &'a mut HttpHostAdapter,
    session: &'a StoredSession,
    role: RouteRole,
) -> ExecutionContext<'a> {
    let route = RouteSelection::new(transport.endpoint(), role).expect("PDS route");
    ExecutionContext::bearer(route, transport, session).expect("bearer context")
}

fn exact(value: serde_json::Value) -> ExactJson {
    necoherence::exact_json::parse_json_text(&value.to_string()).expect("exact JSON input")
}

fn output_json<T: lexicon::WireValue>(response: TypedOperationResponse<T>) -> serde_json::Value {
    let client = Client::new().expect("SDK client");
    let value = client
        .encode_native(
            &response.operation_identity,
            &format!("{}@/defs/main/output/schema", response.operation_identity),
            &response.output,
        )
        .expect("encode typed SDK output");
    let text =
        necoherence::semantic_codegen_runtime::encode_json(&value).expect("encode SDK output JSON");
    serde_json::from_str(&text).expect("SDK output JSON")
}

fn post_record(
    transport: &mut HttpHostAdapter,
    session: &StoredSession,
    text: String,
    created_at: String,
) -> Result<serde_json::Value, SdkFailure> {
    let client = Client::new()?;
    sdk::create_record(&client, &mut bearer(transport, session, RouteRole::PdsRepository),
        lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
            repo: session.binding().did().as_str().into(),
            collection: "app.bsky.feed.post".into(),
            record: exact(serde_json::json!({"$type":"app.bsky.feed.post", "text":text, "createdAt":created_at})),
            rkey: None, validate: None, swapCommit: None, extras: Vec::new(),
        }).map(output_json)
}

fn start(storage: LocalPdsStorage) -> neco_atproto_pds::RunningLocalPds {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve listener");
    let bind = listener.local_addr().expect("listener address");
    drop(listener);
    let runtime = LocalPdsRuntime::start(
        LocalPdsLaunch { bind, storage },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start local runtime");
    wait_ready(runtime.endpoint());
    runtime
}

fn wait_ready(endpoint: &str) {
    for _ in 0..100 {
        let mut executor = host_transport(endpoint);
        if sdk::describe_server(
            &Client::new().expect("SDK client"),
            &mut anonymous(&mut executor, RouteRole::PdsAccount),
        )
        .is_ok()
        {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("local PDS did not become ready");
}

fn firehose(endpoint: &str, cursor: Option<i64>) -> neco_atproto::subscription::Subscription {
    use neco_atproto::subscription::*;
    let request = Client::new()
        .expect("SDK client")
        .subscription_request(
            SubscriptionEndpoint::development(endpoint).expect("endpoint"),
            SubscribeReposParameters {
                cursor: cursor.map(|value| SubscriptionCursor::new(value).expect("cursor")),
                extras: vec![],
            },
        )
        .expect("subscription request");
    let SubscriptionOpen::Open(subscription) = request
        .open(SubscriptionControl::new(
            Default::default(),
            Some(std::time::Instant::now() + Duration::from_secs(30)),
        ))
        .expect("open firehose")
    else {
        panic!("cancelled firehose")
    };
    subscription
}

fn next_commit(
    subscription: &mut neco_atproto::subscription::Subscription,
) -> (i64, String, String, String) {
    use neco_atproto::subscription::*;
    loop {
        match subscription.receive().unwrap_or_else(|failure| {
            if let Some(SubscriptionCause::Message(cause)) = failure.cause() {
                panic!("receive firehose: {cause}");
            }
            panic!("receive firehose: {failure:?}");
        }) {
            SubscriptionReceive::Delivery(delivery) => {
                if let SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(value) =
                    delivery.message
                {
                    return (
                        delivery.sequence.expect("commit cursor").as_i64(),
                        value.repo,
                        value.commit,
                        value.time,
                    );
                }
            }
            SubscriptionReceive::End(end) => panic!("firehose ended: {end:?}"),
            _ => {}
        }
    }
}

fn repository_car(endpoint: &str, did: &str) -> Vec<u8> {
    sdk::get_repo(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut host_transport(endpoint), RouteRole::PdsPublic),
        lexicon::com_atproto_sync_getRepo__defs_main_parameters {
            did: did.to_owned(),
            since: None,
            extras: Vec::new(),
        },
    )
    .expect("repository CAR")
    .output
    .bytes
}

fn create_account(endpoint: &str, handle: &str) -> (String, StoredSession) {
    let mut transport = host_transport(endpoint);
    let client = Client::new().expect("SDK client");
    let account = sdk::create_account(
        &client,
        &mut anonymous(&mut transport, RouteRole::PdsAccount),
        lexicon::com_atproto_server_createAccount__defs_main_input_schema {
            did: None,
            email: None,
            handle: handle.into(),
            inviteCode: None,
            password: Some("password".into()),
            plcOp: None,
            recoveryKey: None,
            verificationCode: None,
            verificationPhone: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create account");
    let did = account["did"].as_str().expect("account DID").to_owned();
    let session = stored_session(endpoint, &account);
    (did, session)
}

fn stored_session(endpoint: &str, output: &serde_json::Value) -> StoredSession {
    StoredSession::bearer(
        neco_atproto_core::Did::new(output["did"].as_str().expect("session DID")).expect("DID"),
        neco_atproto::HttpUrl::parse(endpoint).expect("PDS URL"),
        output["accessJwt"].as_str().expect("access JWT").into(),
        Some(output["refreshJwt"].as_str().expect("refresh JWT").into()),
    )
    .expect("stored session")
}
#[test]
fn contract_ports_validate_every_route() {
    use neco_atproto_pds::{contracts::PdsContracts, xrpc_route_table, XrpcRouteMethod};
    use necoherence::semantic_types::TypeShape;
    let runtime = start(LocalPdsStorage::Memory);
    let contracts = PdsContracts::embedded().expect("contracts");
    let routes = xrpc_route_table();
    assert_eq!(routes.len(), 37);
    for route in routes {
        let operation = contracts.operation(route.nsid).expect("operation");
        let node = contracts
            .graph()
            .find_type(contracts.type_ref(&operation.params).expect("params"))
            .expect("params node");
        let query = match &node.shape {
            TypeShape::Product(product) => match product.fields.first() {
                Some(field) => format!("{}=false&{}=false", field.wire_name, field.wire_name),
                None => "unexpected=value".to_owned(),
            },
            TypeShape::Unit => "unexpected=value".to_owned(),
            shape => panic!("unexpected parameter shape {shape:?}"),
        };
        let query = if route.method == XrpcRouteMethod::Post
            && operation
                .input
                .encoding
                .as_deref()
                .is_none_or(|mime| mime == "application/json")
        {
            String::new()
        } else {
            query
        };
        let method = match route.method {
            XrpcRouteMethod::Get => "GET",
            XrpcRouteMethod::Post => "POST",
        };
        let (status, failure) = request(
            runtime.endpoint(),
            method,
            &format!("/xrpc/{}?{query}", route.nsid),
            None,
            "[]",
        );
        assert_eq!(status, 400, "{}: {failure}", route.nsid);
        assert_eq!(failure["error"], "InvalidRequest", "{}", route.nsid);
        let message = failure["message"].as_str().expect("message");
        assert!(message.len() < 240, "{message}");
        assert!(
            message.contains("params") || message.contains("query") || message.contains("input"),
            "{message}"
        );
        for debug in [
            "ValueFailure",
            "Rejected(",
            "TypeRef",
            "WrongValueKind(",
            "DefaultFailure",
        ] {
            assert!(!message.contains(debug), "{message}");
        }
    }
    for body in ["null", "{}"] {
        let (status, failure) = request(
            runtime.endpoint(),
            "GET",
            "/xrpc/com.atproto.server.describeServer",
            None,
            body,
        );
        assert_eq!(status, 400, "{failure}");
        assert_eq!(failure["message"], "input $: empty HTTP body is required");
    }
    let (status, account) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"contract-ports.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let token = account["accessJwt"].as_str();
    for limit in ["50", "50.0"] {
        let (status, output) = request(
            runtime.endpoint(),
            "GET",
            &format!("/xrpc/app.bsky.feed.getTimeline?limit={limit}"),
            token,
            "",
        );
        assert_eq!(status, 200, "{output}");
        assert_eq!(output, serde_json::json!({"feed":[]}));
    }
    let mut outputs = Vec::new();
    for integer in ["9007199254740993", "9007199254740993.0"] {
        let body = format!(
            r#"{{"repo":{},"collection":"app.bsky.actor.status","rkey":"self","record":{{"$type":"app.bsky.actor.status","status":"app.bsky.actor.status#live","createdAt":"2026-10-15T00:00:00Z","durationMinutes":{integer},"extraInteger":{integer}}}}}"#,
            account["did"],
        );
        let (status, output) = request(
            runtime.endpoint(),
            "POST",
            "/xrpc/com.atproto.repo.putRecord",
            token,
            &body,
        );
        assert_eq!(status, 200, "{output}");
        outputs.push(output);
    }
    assert_eq!(outputs[0]["cid"], outputs[1]["cid"]);
    let (status, record) = request(
        runtime.endpoint(),
        "GET",
        &format!(
            "/xrpc/com.atproto.repo.getRecord?repo={}&collection=app.bsky.actor.status&rkey=self",
            account["did"].as_str().expect("did")
        ),
        None,
        "",
    );
    assert_eq!(status, 200, "{record}");
    assert_eq!(
        record["value"]["durationMinutes"].as_i64(),
        Some(9007199254740993)
    );
    assert_eq!(
        record["value"]["extraInteger"].as_i64(),
        Some(9007199254740993)
    );
    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");
}

#[test]
fn file_runtime_rejects_legacy_plc_document_storage_with_the_file_path() {
    let directory = tempfile::tempdir().expect("data directory");
    let path = directory.path().join("plc-directory.json");
    let legacy = serde_json::json!({
        "did:plc:legacy": {
            "did": "did:plc:legacy",
            "rotation_keys": [],
            "verification_methods": {},
            "also_known_as": ["at://legacy.test"],
            "services": {},
            "sig": "",
        },
    });
    std::fs::write(&path, serde_json::to_vec(&legacy).expect("legacy JSON"))
        .expect("write legacy document");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only file");
    }
    let result = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().expect("bind"),
            storage: LocalPdsStorage::File(directory.path().to_owned()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    );
    let error = match result {
        Err(error) => error,
        Ok(runtime) => {
            runtime
                .stop_handle()
                .request_stop()
                .expect("stop unexpected runtime");
            runtime.join().expect("join unexpected runtime");
            panic!("legacy PLC storage must fail");
        }
    };
    assert!(
        matches!(&error, neco_atproto_pds::PdsRuntimeFailure::UnsupportedPlcDirectoryFormat { path: found, .. } if found == &path)
    );
    let message = error.to_string();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(
        message.contains("previous format with one operation per DID"),
        "{message}"
    );
    assert!(
        message.contains("Specify a new data directory with --data-dir."),
        "{message}"
    );
}

#[test]
fn file_runtime_explains_previous_single_operation_directory_format() {
    let directory = tempfile::tempdir().unwrap();
    let storage = LocalPdsStorage::File(directory.path().to_owned());
    let runtime = start(storage.clone());
    let (did, _) = create_account(runtime.endpoint(), "plc-previous-format.test");
    runtime.stop_handle().request_stop().unwrap();
    runtime.join().unwrap();
    let path = directory.path().join("plc-directory.json");
    let current: std::collections::BTreeMap<String, Vec<serde_json::Value>> =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(current[&did].len(), 1);
    let previous: std::collections::BTreeMap<_, _> = current
        .into_iter()
        .map(|(did, operations)| (did, operations.into_iter().next().unwrap()))
        .collect();
    std::fs::write(&path, serde_json::to_vec(&previous).unwrap()).unwrap();
    let error = match LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().unwrap(),
            storage,
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    ) {
        Err(error) => error,
        Ok(runtime) => {
            runtime.stop_handle().request_stop().unwrap();
            runtime.join().unwrap();
            panic!("previous PLC directory format must fail");
        }
    };
    assert!(
        matches!(&error, neco_atproto_pds::PdsRuntimeFailure::UnsupportedPlcDirectoryFormat { path: found, .. } if found == &path)
    );
    let message = error.to_string();
    assert_eq!(message, format!(
        "PLC directory file {} uses a previous format with one operation per DID; this version supports operation lists per DID. Specify a new data directory with --data-dir.",
        path.display(),
    ));
    let source = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<serde_json::Error>()
        .unwrap();
    assert!(source.is_data());
    assert!(source.to_string().contains("expected a sequence"));
    assert!(!message.contains("invalid type: map"));
    assert!(!message.contains("expected a sequence"));
    assert!(!message.contains("UnsupportedPlcDirectoryFormat"));
}

#[test]
#[cfg(feature = "test-fixtures")]
fn file_runtime_explains_unsupported_schema_and_new_data_directory() {
    let directory = tempfile::tempdir().expect("data directory");
    let path = directory.path().join("pds-state.json");
    std::fs::write(&path, br#"{"schema_version":5}"#).expect("write schema 5 state");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only file");
    }
    let result = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().expect("bind"),
            storage: LocalPdsStorage::File(directory.path().to_owned()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    );
    let error = match result {
        Err(error) => error,
        Ok(runtime) => {
            runtime
                .stop_handle()
                .request_stop()
                .expect("stop unexpected runtime");
            runtime.join().expect("join unexpected runtime");
            panic!("schema 5 storage must fail");
        }
    };
    let message = error.to_string();
    assert!(
        message.contains("PDS data schema version 5 is unsupported"),
        "{message}"
    );
    assert!(
        message.contains(&format!(
            "this version supports schema version {}",
            neco_atproto_pds::persistent_state::PDS_SCHEMA_VERSION,
        )),
        "{message}"
    );
    assert!(
        message.contains("Specify a new data directory with --data-dir."),
        "{message}"
    );
    assert!(!message.contains("UnsupportedSchemaVersion("), "{message}");
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
    let mut persistence = None;
    while let Some(current) = source {
        if let Some(failure) =
            current.downcast_ref::<neco_atproto_pds::persistent_state::PersistenceFailure>()
        {
            persistence = Some(failure);
            break;
        }
        source = current.source();
    }
    assert!(
        matches!(
            persistence,
            Some(
                neco_atproto_pds::persistent_state::PersistenceFailure::UnsupportedSchemaVersion(5)
            )
        ),
        "{error:?}"
    );
}

#[test]
fn memory_runtime_creates_account_posts_and_stops() {
    let runtime = start(LocalPdsStorage::Memory);
    assert!(runtime.listener_thread_is_alive());
    let endpoint = runtime.endpoint().to_owned();
    let (did, session) = create_account(&endpoint, "memory-runtime.test");
    let mut transport = host_transport(&endpoint);
    let post = post_record(
        &mut transport,
        &session,
        "local runtime post".to_owned(),
        "2026-08-12T00:00:00Z".to_owned(),
    )
    .expect("post through runtime");
    assert_eq!(
        neco_atproto_core::AtUri::new(post["uri"].as_str().expect("post URI"))
            .expect("AT URI")
            .authority()
            .as_str(),
        did
    );
    let author_feed = sdk::get_author_feed(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublicAppGateway),
        lexicon::app_bsky_feed_getAuthorFeed__defs_main_parameters {
            actor: "memory-runtime.test".into(),
            limit: Some(1u8.into()),
            cursor: None,
            filter: None,
            includePins: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .unwrap_or_else(|error| match error.cause() {
        neco_atproto::SdkCause::Xrpc(cause) => panic!(
            "read public author feed: {cause:?}; remote={:?}",
            cause.remote_error()
        ),
        neco_atproto::SdkCause::Runtime(cause) => panic!("read public author feed: {cause:?}"),
        cause => panic!("read public author feed: {error}; {cause:?}"),
    });
    assert_eq!(author_feed["feed"].as_array().expect("feed").len(), 1);
    assert_eq!(
        author_feed["feed"][0]["post"]["record"]["text"],
        "local runtime post"
    );
    let described = sdk::describe_repo(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublic),
        lexicon::com_atproto_repo_describeRepo__defs_main_parameters {
            repo: "memory-runtime.test".into(),
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("describe repository by handle");
    assert_eq!(described["did"].as_str().expect("repository DID"), did);
    let records = sdk::list_records(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublic),
        lexicon::com_atproto_repo_listRecords__defs_main_parameters {
            repo: "memory-runtime.test".into(),
            collection: "app.bsky.feed.post".into(),
            limit: Some(1u8.into()),
            cursor: None,
            reverse: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("list repository records by handle");
    assert_eq!(records["records"].as_array().expect("records").len(), 1);
    assert_eq!(records["records"][0]["value"]["text"], "local runtime post");
    let archive = sdk::get_repo(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublic),
        lexicon::com_atproto_sync_getRepo__defs_main_parameters {
            did: described["did"]
                .as_str()
                .expect("repository DID")
                .to_owned(),
            since: None,
            extras: Vec::new(),
        },
    )
    .map(|response| response.output)
    .expect("export repository by handle");
    assert!(neco_atproto::decode_car(
        &archive.bytes,
        neco_atproto::CarLimits {
            max_bytes: archive.bytes.len(),
            max_blocks: archive.bytes.len(),
            max_block_bytes: archive.bytes.len()
        }
    )
    .is_ok());
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
}

#[test]
fn memory_runtime_reads_public_post_thread() {
    let runtime = start(LocalPdsStorage::Memory);
    let endpoint = runtime.endpoint().to_owned();
    let (did, session) = create_account(&endpoint, "thread-runtime.test");
    let mut transport = host_transport(&endpoint);
    let root = post_record(
        &mut transport,
        &session,
        "root post".to_owned(),
        "2026-08-12T00:00:00Z".to_owned(),
    )
    .expect("create root post");
    let reply = serde_json::json!({
        "$type": "app.bsky.feed.post",
        "text": "reply post",
        "createdAt": "2026-08-12T00:00:01Z",
        "reply": {
            "root": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")},
            "parent": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")}
        }
    });
    let reply_output = sdk::create_record(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &session, RouteRole::PdsRepository),
        lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
            repo: did,
            collection: "app.bsky.feed.post".into(),
            rkey: Some("reply".into()),
            validate: Some(true),
            record: exact(serde_json::json!(reply)),
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create reply post");
    let thread = sdk::get_post_thread(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublicAppGateway),
        lexicon::app_bsky_feed_getPostThread__defs_main_parameters {
            uri: root["uri"].as_str().expect("post uri").to_owned(),
            depth: Some(6u8.into()),
            parentHeight: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .unwrap_or_else(|error| match error.cause() {
        neco_atproto::SdkCause::Xrpc(cause) => panic!("read public post thread: {cause:?}"),
        neco_atproto::SdkCause::Runtime(cause) => panic!("read public post thread: {cause:?}"),
        cause => panic!("read public post thread: {error}; {cause:?}"),
    });
    let encoded = thread;
    assert_eq!(encoded["thread"]["post"]["record"]["text"], "root post");
    assert_eq!(encoded["thread"]["post"]["cid"], root["cid"]);
    assert_eq!(
        encoded["thread"]["replies"][0]["post"]["cid"],
        reply_output["cid"]
    );
    assert_eq!(
        encoded["thread"]["replies"][0]["post"]["record"]["text"],
        "reply post"
    );
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
}

#[test]
fn memory_runtime_lists_reply_notifications_for_parent_author() {
    let runtime = start(LocalPdsStorage::Memory);
    let endpoint = runtime.endpoint().to_owned();
    let (alice_did, alice_session) = create_account(&endpoint, "notification-alice.test");
    let (bob_did, bob_session) = create_account(&endpoint, "notification-bob.test");
    let mut transport = host_transport(&endpoint);
    let root = post_record(
        &mut transport,
        &alice_session,
        "root post".to_owned(),
        "2026-08-12T00:00:00Z".to_owned(),
    )
    .expect("create root post");
    let reply = serde_json::json!({
        "$type": "app.bsky.feed.post",
        "text": "reply post",
        "createdAt": "2026-08-12T00:00:01Z",
        "reply": {
            "root": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")},
            "parent": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")}
        }
    });
    sdk::create_record(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &bob_session, RouteRole::PdsRepository),
        lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
            repo: bob_did.clone(),
            collection: "app.bsky.feed.post".into(),
            rkey: Some("reply".into()),
            validate: Some(true),
            record: exact(serde_json::json!(reply)),
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create reply post");
    let notifications = sdk::list_notifications(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &alice_session, RouteRole::PdsAccountGateway),
        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
            reasons: None,
            limit: Some(1u8.into()),
            priority: None,
            cursor: None,
            seenAt: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("read reply notification");
    assert_eq!(
        notifications["notifications"]
            .as_array()
            .expect("notifications")
            .len(),
        1
    );
    let notification = &notifications["notifications"][0];
    assert_eq!(notification["reason"], "reply");
    assert_eq!(notification["author"]["did"], bob_did.as_str());
    assert_eq!(notification["author"]["handle"], "notification-bob.test");
    assert_eq!(
        notification["reasonSubject"].as_str(),
        Some(root["uri"].as_str().expect("post uri"))
    );
    assert_eq!(notification["record"]["text"], "reply post");
    let updated_reply = serde_json::json!({
        "$type": "app.bsky.feed.post",
        "text": "updated reply post",
        "createdAt": "2026-08-12T00:00:02Z",
        "reply": {
            "root": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")},
            "parent": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")}
        }
    });
    sdk::put_record(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &bob_session, RouteRole::PdsRepository),
        lexicon::com_atproto_repo_putRecord__defs_main_input_schema {
            repo: bob_did.clone(),
            collection: "app.bsky.feed.post".into(),
            rkey: "reply".into(),
            validate: Some(true),
            record: exact(serde_json::json!(updated_reply)),
            swapRecord: None,
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("update reply post");
    let notifications_after_update = sdk::list_notifications(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &alice_session, RouteRole::PdsAccountGateway),
        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
            reasons: None,
            limit: Some(2u8.into()),
            priority: None,
            cursor: None,
            seenAt: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("read notifications after reply update");
    assert_eq!(
        notifications_after_update["notifications"]
            .as_array()
            .expect("notifications")
            .len(),
        1
    );
    assert_eq!(
        notifications_after_update["notifications"][0]["record"]["text"],
        "reply post"
    );
    let bob_notifications = sdk::list_notifications(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &bob_session, RouteRole::PdsAccountGateway),
        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
            reasons: None,
            limit: Some(1u8.into()),
            priority: None,
            cursor: None,
            seenAt: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("read actor notifications");
    assert!(bob_notifications["notifications"]
        .as_array()
        .expect("notifications")
        .is_empty());
    assert_eq!(alice_did.as_str(), alice_session.binding().did().as_str());
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
}

#[test]
fn file_runtime_restores_reply_notifications() {
    let directory = tempfile::tempdir().expect("temp directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    let (alice_did, alice_session) = create_account(&endpoint, "notification-file-alice.test");
    let (bob_did, bob_session) = create_account(&endpoint, "notification-file-bob.test");
    let mut transport = host_transport(&endpoint);
    let root = post_record(
        &mut transport,
        &alice_session,
        "durable root post".to_owned(),
        "2026-08-12T00:00:00Z".to_owned(),
    )
    .expect("create durable root post");
    let reply = serde_json::json!({
        "$type": "app.bsky.feed.post",
        "text": "durable reply post",
        "createdAt": "2026-08-12T00:00:01Z",
        "reply": {
            "root": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")},
            "parent": {"uri": root["uri"].as_str().expect("post uri"), "cid": root["cid"].as_str().expect("post cid")}
        }
    });
    let reply = sdk::create_record(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &bob_session, RouteRole::PdsRepository),
        lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
            repo: bob_did,
            collection: "app.bsky.feed.post".into(),
            rkey: Some("reply-post".into()),
            validate: Some(true),
            record: exact(serde_json::json!(reply)),
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create durable reply post");
    let before_restart = sdk::list_notifications(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &alice_session, RouteRole::PdsAccountGateway),
        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
            reasons: None,
            limit: Some(1u8.into()),
            priority: None,
            cursor: None,
            seenAt: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("read notification before restart");
    assert_eq!(
        before_restart["notifications"]
            .as_array()
            .expect("notifications")
            .len(),
        1
    );
    assert_eq!(before_restart["notifications"][0]["uri"], reply["uri"]);
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");

    let restarted = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = restarted.endpoint().to_owned();
    let mut transport = host_transport(&endpoint);
    let session = sdk::create_session(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsAccount),
        lexicon::com_atproto_server_createSession__defs_main_input_schema {
            identifier: "notification-file-alice.test".into(),
            password: "password".into(),
            authFactorToken: None,
            allowTakendown: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create session after restart");
    let alice_session = stored_session(&endpoint, &session);
    let after_restart = sdk::list_notifications(
        &Client::new().expect("SDK client"),
        &mut bearer(&mut transport, &alice_session, RouteRole::PdsAccountGateway),
        lexicon::app_bsky_notification_listNotifications__defs_main_parameters {
            reasons: None,
            limit: Some(1u8.into()),
            priority: None,
            cursor: None,
            seenAt: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("read notification after restart");
    assert_eq!(
        after_restart["notifications"]
            .as_array()
            .expect("notifications")
            .len(),
        1
    );
    assert_eq!(after_restart["notifications"][0]["uri"], reply["uri"]);
    assert_eq!(after_restart["notifications"][0]["reason"], "reply");
    assert_eq!(
        after_restart["notifications"][0]["record"]["text"],
        "durable reply post"
    );
    assert_eq!(alice_session.binding().did().as_str(), alice_did.as_str());
    restarted
        .stop_handle()
        .request_stop()
        .expect("request stop");
    restarted.join().expect("stop restarted runtime");
}

struct TestGrantStore {
    active: Versioned<Occupant>,
}

impl OAuthSessionStore for TestGrantStore {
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

fn consume_refresh_grant(session: &StoredSession) -> RefreshGrant {
    let rev = SessionRevision::new(1, 1);
    let mut store = TestGrantStore {
        active: Versioned::new(rev, Occupant::Session(session.clone())),
    };
    let ConsumeOutcome::Grant(grant) = RefreshConsumer::consume(
        &mut store,
        rev,
        ConsumePurpose::Refresh,
        Duration::from_secs(1),
    )
    .expect("consume grant") else {
        panic!("expected RefreshGrant");
    };
    grant
}

fn with_refresh_bearer<R>(
    transport: &mut HttpHostAdapter,
    session: &StoredSession,
    f: impl FnOnce(&mut ExecutionContext<'_>) -> R,
) -> R {
    let grant = consume_refresh_grant(session);
    let route =
        RouteSelection::new(transport.endpoint(), RouteRole::PdsAccount).expect("PDS route");
    let mut ctx =
        ExecutionContext::bearer_refresh(route, transport, &grant).expect("refresh context");
    f(&mut ctx)
}

#[test]
fn memory_runtime_revokes_access_and_refresh_sessions() {
    let runtime = start(LocalPdsStorage::Memory);
    let endpoint = runtime.endpoint().to_owned();
    let (_, session) = create_account(&endpoint, "session-memory.test");
    let client = Client::new().expect("SDK client");
    let mut transport = host_transport(&endpoint);
    sdk::get_session(
        &client,
        &mut bearer(&mut transport, &session, RouteRole::PdsAccount),
    )
    .expect("access before logout");
    let refreshed = with_refresh_bearer(&mut transport, &session, |ctx| {
        sdk::refresh_session(&client, ctx)
    })
    .map(output_json)
    .expect("refresh before logout");
    let renewed = stored_session(&endpoint, &refreshed);
    with_refresh_bearer(&mut transport, &session, |ctx| {
        sdk::delete_session(&client, ctx)
    })
    .expect("logout");
    for session in [&session, &renewed] {
        assert!(sdk::get_session(
            &client,
            &mut bearer(&mut transport, session, RouteRole::PdsAccount),
        )
        .is_err());
        assert!(with_refresh_bearer(&mut transport, session, |ctx| {
            sdk::refresh_session(&client, ctx)
        })
        .is_err());
        assert!(with_refresh_bearer(&mut transport, session, |ctx| {
            sdk::delete_session(&client, ctx)
        })
        .is_err());
    }
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop memory runtime");
}

#[test]
fn file_runtime_restores_access_refresh_and_session_revocation() {
    let directory = tempfile::tempdir().expect("temp directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    create_account(&endpoint, "session-restart.test");
    let client = Client::new().expect("SDK client");
    let login = sdk::create_session(
        &client,
        &mut anonymous(&mut host_transport(&endpoint), RouteRole::PdsAccount),
        lexicon::com_atproto_server_createSession__defs_main_input_schema {
            identifier: "session-restart.test".into(),
            password: "password".into(),
            authFactorToken: None,
            allowTakendown: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("login before restart");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");

    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    let session = stored_session(&endpoint, &login);
    let mut transport = host_transport(&endpoint);
    let account = sdk::get_session(
        &client,
        &mut bearer(&mut transport, &session, RouteRole::PdsAccount),
    )
    .map(output_json)
    .expect("access after restart");
    assert_eq!(account["did"], login["did"]);
    let refreshed = with_refresh_bearer(&mut transport, &session, |ctx| {
        sdk::refresh_session(&client, ctx)
    })
    .map(output_json)
    .expect("refresh after restart");
    assert_eq!(refreshed["did"], login["did"]);
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");

    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    let session = stored_session(&endpoint, &login);
    let renewed = stored_session(&endpoint, &refreshed);
    let mut transport = host_transport(&endpoint);
    sdk::get_session(
        &client,
        &mut bearer(&mut transport, &renewed, RouteRole::PdsAccount),
    )
    .expect("refreshed access after restart");
    with_refresh_bearer(&mut transport, &session, |ctx| {
        sdk::delete_session(&client, ctx)
    })
    .expect("logout after restart");
    for session in [&session, &renewed] {
        assert!(sdk::get_session(
            &client,
            &mut bearer(&mut transport, session, RouteRole::PdsAccount),
        )
        .is_err());
        assert!(with_refresh_bearer(&mut transport, session, |ctx| {
            sdk::refresh_session(&client, ctx)
        })
        .is_err());
        assert!(with_refresh_bearer(&mut transport, session, |ctx| {
            sdk::delete_session(&client, ctx)
        })
        .is_err());
    }
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");

    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    let mut transport = host_transport(&endpoint);
    for output in [&login, &refreshed] {
        let session = stored_session(&endpoint, output);
        assert!(sdk::get_session(
            &client,
            &mut bearer(&mut transport, &session, RouteRole::PdsAccount),
        )
        .is_err());
        assert!(with_refresh_bearer(&mut transport, &session, |ctx| {
            sdk::refresh_session(&client, ctx)
        })
        .is_err());
        assert!(with_refresh_bearer(&mut transport, &session, |ctx| {
            sdk::delete_session(&client, ctx)
        })
        .is_err());
    }
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");
}

#[test]
#[cfg(feature = "test-fixtures")]
fn file_runtime_restores_accounts_and_repositories() {
    let directory = tempfile::tempdir().expect("temp directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = runtime.endpoint().to_owned();
    let (did, session) = create_account(&endpoint, "file-runtime.test");
    let mut transport = host_transport(&endpoint);
    let websocket = format!(
        "ws://{}",
        endpoint.strip_prefix("http://").expect("HTTP endpoint")
    );
    let mut source = firehose(&websocket, None);
    let before_sequence = neco_atproto_core::Datetime::new(
        neco_atproto_sync::producer::sequence_time().expect("clock"),
    )
    .expect("before sequence");
    let _post = post_record(
        &mut transport,
        &session,
        "durable runtime post".to_owned(),
        "2026-08-12T00:00:00Z".to_owned(),
    )
    .expect("post through file runtime");
    let (post_cursor, repo, durable_commit, live_time) = next_commit(&mut source);
    let after_sequence = neco_atproto_core::Datetime::new(
        neco_atproto_sync::producer::sequence_time().expect("clock"),
    )
    .expect("after sequence");
    let live_datetime =
        neco_atproto_core::Datetime::new(&live_time).expect("live sequence datetime");
    assert!(live_datetime.compare(&before_sequence).is_ge());
    assert!(live_datetime.compare(&after_sequence).is_le());
    assert_eq!(repo, did);
    source.close().expect("close live firehose");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop file runtime");
    let state_events = read_durable_events(directory.path());
    let persisted = state_events
        .iter()
        .find(|event| event.cursor() == post_cursor as u64)
        .expect("persisted event");
    assert_eq!(persisted.sequenced_at(), live_time);
    let original_frames = neco_atproto_pds::firehose::durable_event_frames_since(&state_events, 0)
        .expect("original replay frames");

    let restarted = start(LocalPdsStorage::File(directory.path().to_path_buf()));
    let endpoint = restarted.endpoint().to_owned();
    let websocket = format!(
        "ws://{}",
        endpoint.strip_prefix("http://").expect("HTTP endpoint")
    );
    let mut source = firehose(&websocket, Some(post_cursor.saturating_sub(1)));
    let (replay_cursor, repo, replay_commit, replay_time) = next_commit(&mut source);
    assert_eq!(replay_cursor, post_cursor);
    assert_eq!(repo, did);
    assert_eq!(replay_commit, durable_commit);
    assert_eq!(replay_time, live_time);
    let restored_events = read_durable_events(directory.path());
    let replay_frames = neco_atproto_pds::firehose::durable_event_frames_since(&restored_events, 0)
        .expect("restored replay frames");
    assert_eq!(original_frames.len(), replay_frames.len());
    for (original, replay) in original_frames.iter().zip(&replay_frames) {
        assert_eq!(original.seq, replay.seq);
        assert_eq!(original.kind, replay.kind);
        assert_eq!(original.payload, replay.payload);
    }
    source.close().expect("close replay firehose");
    let mut transport = host_transport(&endpoint);
    let session = sdk::create_session(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsAccount),
        lexicon::com_atproto_server_createSession__defs_main_input_schema {
            identifier: "file-runtime.test".into(),
            password: "password".into(),
            authFactorToken: None,
            allowTakendown: None,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("create session after restart");
    let repository = sdk::describe_repo(
        &Client::new().expect("SDK client"),
        &mut anonymous(&mut transport, RouteRole::PdsPublic),
        lexicon::com_atproto_repo_describeRepo__defs_main_parameters {
            repo: did,
            extras: Vec::new(),
        },
    )
    .map(output_json)
    .expect("describe durable repository");
    assert!(repository["collections"]
        .as_array()
        .expect("collections")
        .iter()
        .any(|collection| collection.as_str() == Some("app.bsky.feed.post")));
    assert_eq!(session["handle"].as_str(), Some("file-runtime.test"));
    restarted
        .stop_handle()
        .request_stop()
        .expect("request stop");
    restarted.join().expect("stop restarted runtime");
}

fn plc_get(endpoint: &str, path: &str) -> (u16, serde_json::Value) {
    use std::io::{Read, Write};

    let authority = endpoint.strip_prefix("http://").expect("HTTP endpoint");
    let mut stream = std::net::TcpStream::connect(authority).expect("connect PLC endpoint");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
    )
    .expect("send PLC request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("read PLC response");
    let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    let status = headers
        .split_whitespace()
        .nth(1)
        .expect("HTTP status")
        .parse()
        .expect("status number");
    (status, serde_json::from_str(body).expect("PLC JSON"))
}

#[test]
fn local_plc_http_returns_verified_document_and_directory_not_found() {
    for file_storage in [false, true] {
        let directory = tempfile::tempdir().expect("data directory");
        let storage = if file_storage {
            LocalPdsStorage::File(directory.path().to_owned())
        } else {
            LocalPdsStorage::Memory
        };
        let runtime = start(storage.clone());
        let (did, _) = create_account(runtime.endpoint(), "plc-http.test");
        let path = format!("/{}", did.replace(':', "%3A"));
        let (status, document) = plc_get(runtime.endpoint(), &path);
        assert_eq!(status, 200);
        assert_eq!(document["id"], did);
        assert_eq!(document["alsoKnownAs"][0], "at://plc-http.test");
        assert_eq!(
            document["service"][0]["serviceEndpoint"],
            runtime.endpoint()
        );
        let (status, failure) =
            plc_get(runtime.endpoint(), "/did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(status, 404);
        assert_eq!(failure["error"], "DidNotFound");
        assert!(failure["message"]
            .as_str()
            .expect("failure message")
            .contains("DID not found"));
        runtime.stop_handle().request_stop().expect("stop");
        runtime.join().expect("join");
        if file_storage {
            let restarted = start(storage);
            let (status, restored) = plc_get(restarted.endpoint(), &path);
            assert_eq!(status, 200);
            assert_eq!(restored, document);
            restarted.stop_handle().request_stop().expect("stop");
            restarted.join().expect("join");
        }
    }
}

fn request(
    endpoint: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, serde_json::Value) {
    let (status, body) = request_body(endpoint, method, path, token, body);
    (status, serde_json::from_str(&body).expect("response JSON"))
}

fn request_body(
    endpoint: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &str,
) -> (u16, String) {
    use std::io::{Read, Write};
    let authority = endpoint.strip_prefix("http://").expect("HTTP endpoint");
    let mut stream = std::net::TcpStream::connect(authority).expect("connect PDS");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    let authorization = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {authority}\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).expect("send request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    let status = headers
        .split_whitespace()
        .nth(1)
        .expect("status")
        .parse()
        .expect("status number");
    (status, body.to_owned())
}

#[test]
fn exact_integer_record_survives_http_and_restart() {
    fn assert_record(output: &serde_json::Value, cid: &serde_json::Value) {
        assert_eq!(
            output["value"]["durationMinutes"].as_i64(),
            Some(9007199254740993)
        );
        assert_eq!(
            output["value"]["extraInteger"].as_i64(),
            Some(9007199254740993)
        );
        assert_eq!(&output["cid"], cid);
    }
    let directory = tempfile::tempdir().expect("data directory");
    let storage = LocalPdsStorage::File(directory.path().to_owned());
    let runtime = start(storage.clone());
    let (status, account) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"exact-integer.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let did = account["did"].as_str().expect("DID");
    let token = account["accessJwt"].as_str().expect("access JWT");
    let body = serde_json::json!({
        "repo": did, "collection": "app.bsky.actor.status", "rkey": "self",
        "record": {"$type": "app.bsky.actor.status", "status": "app.bsky.actor.status#live",
            "createdAt": "2026-10-15T00:00:00Z", "durationMinutes": 9007199254740993i64,
            "extraInteger": 9007199254740993i64}
    })
    .to_string();
    let (status, written) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        Some(token),
        &body,
    );
    assert_eq!(status, 200, "{written}");
    let cid = &written["cid"];
    assert!(cid.as_str().is_some());
    let get_path = format!(
        "/xrpc/com.atproto.repo.getRecord?repo={did}&collection=app.bsky.actor.status&rkey=self"
    );
    let (status, record) = request(runtime.endpoint(), "GET", &get_path, None, "");
    assert_eq!(status, 200, "{record}");
    assert_record(&record, cid);
    let list_path =
        format!("/xrpc/com.atproto.repo.listRecords?repo={did}&collection=app.bsky.actor.status");
    let (status, records) = request(runtime.endpoint(), "GET", &list_path, None, "");
    assert_eq!(status, 200, "{records}");
    assert_eq!(records["records"].as_array().expect("records").len(), 1);
    assert_record(&records["records"][0], cid);
    {
        let decimal = "1.5";
        let mut invalid: serde_json::Value = serde_json::from_str(&body).expect("record JSON");
        invalid["record"]["extraInteger"] = serde_json::from_str(decimal).expect("decimal JSON");
        let (status, failure) = request(
            runtime.endpoint(),
            "POST",
            "/xrpc/com.atproto.repo.putRecord",
            Some(token),
            &invalid.to_string(),
        );
        assert_eq!(status, 400, "{failure}");
        assert_eq!(failure["error"], "InvalidRequest");
    }
    let decimal_body = body.replace("9007199254740993", "9007199254740993.0");
    let (status, written_decimal) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.repo.putRecord",
        Some(token),
        &decimal_body,
    );
    assert_eq!(status, 200, "{written_decimal}");
    assert_eq!(&written_decimal["cid"], cid);
    let (status, failure) = request(
        runtime.endpoint(),
        "GET",
        &format!("{list_path}&limit=1.5"),
        None,
        "",
    );
    assert_eq!(status, 400, "{failure}");
    assert_eq!(failure["error"], "InvalidRequest");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
    let restarted = start(storage);
    let (status, restored) = request(restarted.endpoint(), "GET", &get_path, None, "");
    assert_eq!(status, 200, "{restored}");
    assert_record(&restored, cid);
    restarted
        .stop_handle()
        .request_stop()
        .expect("request stop");
    restarted.join().expect("stop restarted runtime");
}

#[test]
fn record_schema_follows_validate_mode_on_every_write() {
    let runtime = start(LocalPdsStorage::Memory);
    let (status, account) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"record-schema.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let token = account["accessJwt"].as_str();
    let cases = [
        (
            "app.bsky.feed.post",
            serde_json::json!({
                "$type": "app.bsky.feed.post", "text": 42,
                "createdAt": "2026-10-15T00:00:00Z",
            }),
            false,
            true,
        ),
        (
            "app.bsky.feed.post",
            serde_json::json!({
                "$type": "app.bsky.feed.post", "text": "e\u{301}".repeat(301),
                "createdAt": "2026-10-15T00:00:00Z",
            }),
            false,
            true,
        ),
        (
            "app.bsky.feed.post",
            serde_json::json!({
                "$type": "app.bsky.feed.post", "text": "e\u{301}".repeat(300),
                "createdAt": "2026-10-15T00:00:00Z",
            }),
            true,
            true,
        ),
        (
            "example.unknown.record",
            serde_json::json!({
                "$type": "example.unknown.record",
            }),
            true,
            false,
        ),
        (
            "community.lexicon.preference.ai",
            serde_json::json!({
                "$type": "community.lexicon.preference.ai",
            }),
            true,
            false,
        ),
    ];
    for operation in ["createRecord", "putRecord", "applyWrites"] {
        for (case_index, (collection, record, valid, known)) in cases.iter().enumerate() {
            for (mode_index, validate) in [None, Some(true), Some(false)].into_iter().enumerate() {
                let rkey = format!("{operation}-{case_index}-{mode_index}");
                let mut input = if operation == "applyWrites" {
                    serde_json::json!({
                        "repo": account["did"],
                        "writes": [{
                            "$type": "com.atproto.repo.applyWrites#create",
                            "collection": collection, "rkey": rkey, "value": record,
                        }],
                    })
                } else {
                    serde_json::json!({
                        "repo": account["did"], "collection": collection,
                        "rkey": rkey, "record": record,
                    })
                };
                if let Some(validate) = validate {
                    input["validate"] = serde_json::json!(validate);
                }
                let accepted = match validate {
                    Some(false) => true,
                    Some(true) => *known && *valid,
                    None => *valid,
                };
                let (status, response) = request(
                    runtime.endpoint(),
                    "POST",
                    &format!("/xrpc/com.atproto.repo.{operation}"),
                    token,
                    &input.to_string(),
                );
                assert_eq!(
                    status,
                    if accepted { 200 } else { 400 },
                    "{operation} case {case_index} validate {validate:?}: {response}"
                );
                if !accepted {
                    assert_eq!(response["error"], "InvalidRequest", "{response}");
                    let message = response["message"].as_str().expect("failure message");
                    for debug in ["TypeRef {", "SourceRef {", "Rejected("] {
                        assert!(!message.contains(debug), "{message}");
                    }
                    if case_index < 2 {
                        assert!(message.contains("app.bsky.feed.post.text"), "{message}");
                    }
                    if case_index == 1 {
                        assert!(message.contains("maximum 300 graphemes"), "{message}");
                    }
                }
            }
        }
    }
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
}

#[test]
fn record_admission_failure_is_invalid_request() {
    let runtime = start(LocalPdsStorage::Memory);
    let (status, account) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"admission-failure.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let body = serde_json::json!({
        "repo": account["did"], "collection": "app.bsky.feed.post",
        "record": { "text": "missing type", "createdAt": "2026-10-15T00:00:00Z" }
    })
    .to_string();
    let (status, failure) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.repo.createRecord",
        account["accessJwt"].as_str(),
        &body,
    );
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
    assert_eq!(status, 400, "{failure}");
    assert_eq!(failure["error"], "InvalidRequest");
    let message = failure["message"].as_str().expect("failure message");
    assert!(message.contains("TypeRequired"), "{message}");
    for debug in [
        "RepositoryPath(",
        "RecordAdmission {",
        "RecordAdmissionError {",
        "Cid(",
    ] {
        assert!(!message.contains(debug), "{message}");
    }
}

#[test]
fn missing_blob_zero_limit_is_invalid_request() {
    let runtime = start(LocalPdsStorage::Memory);
    let (status, account) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"missing-blob-limit.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let (status, failure) = request(
        runtime.endpoint(),
        "GET",
        "/xrpc/com.atproto.repo.listMissingBlobs?limit=0",
        account["accessJwt"].as_str(),
        "",
    );
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
    assert_eq!(status, 400, "{failure}");
    assert_eq!(failure["error"], "InvalidRequest");
    let message = failure["message"].as_str().expect("failure message");
    assert!(message.contains("params $.limit"), "{message}");
    assert!(message.contains("below the minimum"), "{message}");
}

#[test]
fn pds_responses_follow_lexicon_for_cli_journey() {
    let directory = tempfile::tempdir().expect("data directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_owned()));
    let endpoint = runtime.endpoint();
    let (status, account) = request(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"journey-reader.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let (other_did, other_session) = create_account(endpoint, "journey-author.test");
    let token = account["accessJwt"].as_str();
    for actor in ["journey-author.test", other_did.as_str()] {
        let (status, profile) = request(
            endpoint,
            "GET",
            &format!("/xrpc/app.bsky.actor.getProfile?actor={actor}"),
            token,
            "",
        );
        assert_eq!(status, 200, "{profile}");
        assert_eq!(profile["did"], other_did);
        assert_eq!(profile["handle"], "journey-author.test");
        let (status, feed) = request(
            endpoint,
            "GET",
            &format!("/xrpc/app.bsky.feed.getAuthorFeed?actor={actor}"),
            None,
            "",
        );
        assert_eq!(status, 200, "{feed}");
        assert_eq!(feed, serde_json::json!({"feed": []}));
    }
    for nsid in ["app.bsky.actor.getProfile", "app.bsky.feed.getAuthorFeed"] {
        let (status, failure) = request(
            endpoint,
            "GET",
            &format!("/xrpc/{nsid}?actor=unregistered.test"),
            token,
            "",
        );
        assert_eq!(status, 400, "{failure}");
        assert_eq!(failure["error"], "InvalidRequest");
    }
    post_record(
        &mut host_transport(endpoint),
        &other_session,
        "another account's post".to_owned(),
        "2026-10-15T00:00:00Z".to_owned(),
    )
    .expect("post as the other account");
    let (status, timeline) = request(
        endpoint,
        "GET",
        "/xrpc/app.bsky.feed.getTimeline",
        token,
        "",
    );
    assert_eq!(status, 200, "{timeline}");
    assert_eq!(timeline, serde_json::json!({"feed": []}));
    let (status, body) = request_body(
        endpoint,
        "POST",
        "/xrpc/app.bsky.actor.putPreferences",
        token,
        r#"{"preferences":[]}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.is_empty(), "{body}");
    let (status, body) = request_body(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.deleteSession",
        account["refreshJwt"].as_str(),
        "",
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.is_empty(), "{body}");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
}

#[test]
fn pds_routes_follow_contract_output_declarations() {
    let mut without_output = Vec::new();
    for route in neco_atproto_pds::xrpc_route_table() {
        if route.output_is_absent() {
            assert_eq!(route.method, neco_atproto_pds::XrpcRouteMethod::Post);
            without_output.push(route.nsid);
        }
    }
    without_output.sort_unstable();
    assert_eq!(
        without_output,
        [
            "app.bsky.actor.putPreferences",
            "com.atproto.identity.requestPlcOperationSignature",
            "com.atproto.identity.submitPlcOperation",
            "com.atproto.repo.importRepo",
            "com.atproto.server.activateAccount",
            "com.atproto.server.deactivateAccount",
            "com.atproto.server.deleteAccount",
            "com.atproto.server.deleteSession",
            "com.atproto.server.requestAccountDelete",
        ]
    );
}

#[test]
#[cfg(feature = "test-fixtures")]
fn activate_account_returns_empty_body() {
    let directory = tempfile::tempdir().expect("data directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_owned()));
    let endpoint = runtime.endpoint();
    let (status, account) = request(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"empty-activation.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    post_record(
        &mut host_transport(endpoint),
        &stored_session(endpoint, &account),
        "activation post".to_owned(),
        "2026-10-15T00:00:00Z".to_owned(),
    )
    .expect("initialize repository");
    let before_sequence = neco_atproto_core::Datetime::new(
        neco_atproto_sync::producer::sequence_time().expect("clock"),
    )
    .expect("before lifecycle sequences");
    let (status, body) = request_body(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.deactivateAccount",
        account["accessJwt"].as_str(),
        "{}",
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.is_empty(), "{body}");
    let (status, body) = request_body(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.activateAccount",
        account["accessJwt"].as_str(),
        "",
    );
    let after_sequence = neco_atproto_core::Datetime::new(
        neco_atproto_sync::producer::sequence_time().expect("clock"),
    )
    .expect("after lifecycle sequences");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
    assert_eq!(status, 200, "{body}");
    assert!(body.is_empty(), "{body}");
    let state_events = read_durable_events(directory.path());
    let lifecycle_events = &state_events[state_events.len() - 4..];
    assert_eq!(
        lifecycle_events
            .iter()
            .map(|event| event.kind())
            .collect::<Vec<_>>(),
        ["#account", "#identity", "#account", "#commit"]
    );
    let frames = neco_atproto_pds::firehose::durable_event_frames_since(lifecycle_events, 0)
        .expect("lifecycle replay");
    for (event, frame) in lifecycle_events.iter().zip(&frames) {
        let sequenced_at = neco_atproto_core::Datetime::new(event.sequenced_at())
            .expect("lifecycle sequence datetime");
        assert!(sequenced_at.compare(&before_sequence).is_ge());
        assert!(sequenced_at.compare(&after_sequence).is_le());
        let payload = neco_cbor::decode_dag(&frame.payload).expect("lifecycle payload");
        assert_eq!(
            payload.required_unsigned("seq").expect("seq"),
            event.cursor()
        );
        assert_eq!(
            payload.required_text("time").expect("time"),
            event.sequenced_at()
        );
    }
    let restarted = start(LocalPdsStorage::File(directory.path().to_owned()));
    let restored_events = read_durable_events(directory.path());
    let restored_frames = neco_atproto_pds::firehose::durable_event_frames_since(
        &restored_events,
        lifecycle_events[0].cursor() - 1,
    )
    .expect("restored lifecycle replay");
    assert_eq!(frames.len(), restored_frames.len());
    for (original, replay) in frames.iter().zip(&restored_frames) {
        assert_eq!(original.seq, replay.seq);
        assert_eq!(original.kind, replay.kind);
        assert_eq!(original.payload, replay.payload);
    }
    restarted
        .stop_handle()
        .request_stop()
        .expect("request stop");
    restarted.join().expect("stop restored lifecycle runtime");
}

#[test]
fn memory_and_file_cursor_replay_continues_live_and_rejects_future() {
    use neco_atproto::subscription::SubscriptionCause;
    let directory = tempfile::tempdir().expect("data directory");
    let cx = neco_atproto::initialize_lexicon()
        .expect("adapter")
        .wire_context()
        .expect("lexicon context");
    for storage in [
        LocalPdsStorage::Memory,
        LocalPdsStorage::File(directory.path().to_path_buf()),
    ] {
        let runtime = start(storage);
        let endpoint = runtime.endpoint().to_owned();
        let (did, session) = create_account(&endpoint, "cursor-contract.test");
        let mut transport = host_transport(&endpoint);
        let websocket = endpoint.replacen("http://", "ws://", 1);
        let bytes = repository_car(&endpoint, &did);
        let (_, commit, root) = neco_atproto_repo::import_repo(&bytes).expect("initial repository");
        let cid = root.as_str();
        let rev = commit.rev().as_str();
        assert_eq!(commit.did().as_str(), did);
        assert!(commit.prev().is_none());
        let archive = neco_atproto_repo::CarArchive::from_bytes(&bytes).expect("initial CAR");
        assert_eq!(archive.roots()[0].as_str(), cid);
        let mut initial = firehose(&websocket, Some(0));
        let required_fields = |kind: &str| -> &'static [&'static str] {
            match kind {
                "identity" => &["seq", "did", "time"],
                "account" => &["seq", "did", "time", "active"],
                "commit" => &[
                    "seq", "rebase", "tooBig", "repo", "commit", "rev", "since", "blocks", "ops",
                    "blobs", "time",
                ],
                "sync" => &["seq", "did", "blocks", "rev", "time"],
                _ => panic!("unknown subscribeRepos event kind: {kind}"),
            }
        };
        for (index, expected) in ["identity", "account", "commit", "sync"]
            .into_iter()
            .enumerate()
        {
            use neco_atproto::subscription::{SubscribeReposMessage, SubscriptionReceive};
            let SubscriptionReceive::Delivery(delivery) =
                initial.receive().expect("creation event")
            else {
                panic!("expected creation event");
            };
            assert_eq!(
                delivery.sequence.expect("creation cursor").as_i64(),
                index as i64 + 1
            );
            let kind = match &delivery.message {
                SubscribeReposMessage::com_atproto_sync_subscribeRepos_identity(_) => "identity",
                SubscribeReposMessage::com_atproto_sync_subscribeRepos_account(_) => "account",
                SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(_) => "commit",
                SubscribeReposMessage::com_atproto_sync_subscribeRepos_sync(_) => "sync",
                _ => panic!("unexpected creation event"),
            };
            let wire =
                lexicon::WireValue::write_wire(&delivery.message, &cx).expect("wire message");
            let wire_text = necoherence::semantic_codegen_runtime::encode_json(&wire)
                .expect("encode message JSON");
            let value: serde_json::Value = serde_json::from_str(&wire_text).expect("message JSON");
            assert_eq!(kind, expected);
            for field in required_fields(kind) {
                assert!(value.get(*field).is_some(), "{kind}: {field}");
            }
            assert_eq!(value["seq"], index + 1);
            neco_atproto_core::Datetime::new(value["time"].as_str().expect("creation time"))
                .expect("valid creation time");
            if kind == "commit" {
                assert_eq!(value["repo"], did);
                assert_eq!(value["commit"]["$link"], cid);
                assert_eq!(value["rev"], rev);
                assert_eq!(value["ops"], serde_json::json!([]));
                assert_eq!(value["blobs"], serde_json::json!([]));
                assert!(value["since"].is_null());
                assert_eq!(value["rebase"], false);
                assert_eq!(value["tooBig"], false);
            } else {
                assert_eq!(value["did"], did);
            }
            if kind == "identity" {
                assert_eq!(value["handle"], "cursor-contract.test");
            }
            if kind == "account" {
                assert_eq!(value["active"], true);
            }
            if kind == "sync" {
                assert_eq!(value["rev"], rev);
            }
        }
        initial.close().expect("close creation replay");
        let mut live_only = firehose(&websocket, None);
        post_record(
            &mut transport,
            &session,
            "first".into(),
            "2026-10-15T00:00:00Z".into(),
        )
        .expect("first post");
        let (first, repo, _, _) = next_commit(&mut live_only);
        assert_eq!(repo, did);
        live_only.close().expect("close live subscription");
        let mut replay = firehose(&websocket, Some(4));
        let (replayed, repo, _, _) = next_commit(&mut replay);
        assert_eq!(replayed, first);
        assert_eq!(repo, did);
        post_record(
            &mut transport,
            &session,
            "second".into(),
            "2026-10-15T00:00:01Z".into(),
        )
        .expect("second post");
        let (second, repo, _, _) = next_commit(&mut replay);
        assert_eq!(second, first + 1);
        assert_eq!(repo, did);
        replay.close().expect("close replay subscription");
        let mut future = firehose(&websocket, Some(second + 1));
        let failure = match future.receive() {
            Err(failure) => failure,
            Ok(_) => panic!("future cursor must fail"),
        };
        assert!(
            matches!(failure.cause(), Some(SubscriptionCause::Remote(error)) if error.error == "FutureCursor")
        );
        runtime.stop_handle().request_stop().expect("request stop");
        runtime.join().expect("stop runtime");
    }
}

#[test]
#[cfg(feature = "test-fixtures")]
fn file_runtime_restores_empty_repository_and_creation_events() {
    let directory = tempfile::tempdir().expect("data directory");
    let storage = LocalPdsStorage::File(directory.path().to_owned());
    let runtime = start(storage.clone());
    let (did, _) = create_account(runtime.endpoint(), "empty-restart.test");
    let original = repository_car(runtime.endpoint(), &did);
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop runtime");
    let before_events = read_durable_events(directory.path());
    for event in &before_events {
        event.validate().expect("valid creation event");
    }
    assert_eq!(
        before_events
            .iter()
            .map(|event| event.kind())
            .collect::<Vec<_>>(),
        ["#identity", "#account", "#commit", "#sync"]
    );
    let frames = neco_atproto_pds::firehose::durable_event_frames_since(&before_events, 0)
        .expect("creation frames");
    let runtime = start(storage);
    let restored = repository_car(runtime.endpoint(), &did);
    assert_eq!(restored, original);
    let mut subscription = firehose(&runtime.endpoint().replacen("http://", "ws://", 1), Some(0));
    use neco_atproto::subscription::SubscriptionReceive;
    for seq in 1..=4 {
        let SubscriptionReceive::Delivery(delivery) =
            subscription.receive().expect("restored event")
        else {
            panic!("expected restored creation event");
        };
        assert_eq!(delivery.sequence.expect("cursor").as_i64(), seq);
    }
    subscription.close().expect("close restored replay");
    runtime.stop_handle().request_stop().expect("request stop");
    runtime.join().expect("stop restored runtime");
    let after_events = read_durable_events(directory.path());
    let restored_frames = neco_atproto_pds::firehose::durable_event_frames_since(&after_events, 0)
        .expect("restored frames");
    assert_eq!(frames.len(), restored_frames.len());
    for (original, restored) in frames.iter().zip(restored_frames) {
        assert_eq!(original.seq, restored.seq);
        assert_eq!(original.kind, restored.kind);
        assert_eq!(original.payload, restored.payload);
    }
}

fn check_preferences(endpoint: &str) -> (String, serde_json::Value) {
    let (status, account) = request(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"preferences-owner.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{account}");
    let token = account["accessJwt"].as_str();
    let get = "/xrpc/app.bsky.actor.getPreferences";
    let put = "/xrpc/app.bsky.actor.putPreferences";
    assert_eq!(request(endpoint, "GET", get, None, "").0, 401);
    assert_eq!(
        request(endpoint, "POST", put, None, r#"{"preferences":[]}"#).0,
        401
    );
    assert_eq!(
        request(endpoint, "GET", get, token, ""),
        (200, serde_json::json!({"preferences": []}))
    );
    let preferences = serde_json::json!({"preferences": [
        {"$type": "app.bsky.actor.defs#adultContentPref", "enabled": true},
        {"$type": "app.bsky.example.preference", "nested": {"value": [1, "two"]}},
        {"$type": "app.bsky.actor.defs#adultContentPref", "enabled": false}
    ]});
    let (status, body) = request_body(endpoint, "POST", put, token, &preferences.to_string());
    assert_eq!(status, 200, "{body}");
    assert!(body.is_empty(), "{body}");
    assert_eq!(
        request(endpoint, "GET", get, token, ""),
        (200, preferences.clone())
    );
    for invalid in [
        r#"{"preferences":[{"enabled":true}]}"#,
        r#"{"preferences":[{"$type":42}]}"#,
        r#"{"preferences":[{"$type":"app.bsky.actor.defs#adultContentPref","enabled":true},{"$type":"app.other.pref"}]}"#,
        r#"{"preferences":[{"$type":"app.bskyish.pref"}]}"#,
    ] {
        let (status, failure) = request(endpoint, "POST", put, token, invalid);
        assert_eq!(status, 400, "{failure}");
        assert_eq!(failure["error"], "InvalidRequest");
        assert_eq!(
            request(endpoint, "GET", get, token, ""),
            (200, preferences.clone())
        );
    }
    let (_, other) = request(
        endpoint,
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"preferences-other.test","password":"password"}"#,
    );
    assert_eq!(
        request(endpoint, "GET", get, other["accessJwt"].as_str(), ""),
        (200, serde_json::json!({"preferences": []}))
    );
    let readonly =
        r#"{"preferences":[{"$type":"app.bsky.actor.defs#declaredAgePref","isOverAge18":true}]}"#;
    assert_eq!(request_body(endpoint, "POST", put, token, readonly).0, 200);
    assert_eq!(
        request(endpoint, "GET", get, token, ""),
        (200, serde_json::json!({"preferences": []}))
    );
    let today = neco_atproto_sync::producer::sequence_time().expect("clock");
    let year: i32 = today[..4].parse().expect("year");
    for (birth, expected) in [
        (
            format!("{}{}T00:00:00Z", year - 16, &today[4..10]),
            [true, true, false],
        ),
        (
            format!("{}{}T23:59:00.123-01:00", year - 16, &today[4..10]),
            [true, false, false],
        ),
        ("1900-01-01T00:00:00Z".to_owned(), [true, true, true]),
        ("2999-01-01T00:00:00Z".to_owned(), [false, false, false]),
    ] {
        let personal = serde_json::json!({"$type": "app.bsky.actor.defs#personalDetailsPref", "birthDate": birth});
        let input = serde_json::json!({"preferences": [
            personal.clone(), {"$type": "app.bsky.actor.defs#declaredAgePref", "isOverAge18": true}
        ]});
        assert_eq!(
            request_body(endpoint, "POST", put, token, &input.to_string()).0,
            200
        );
        assert_eq!(
            request(endpoint, "GET", get, token, ""),
            (
                200,
                serde_json::json!({"preferences": [
                    personal,
                    {"$type": "app.bsky.actor.defs#declaredAgePref", "isOverAge13": expected[0],
                     "isOverAge16": expected[1], "isOverAge18": expected[2]}
                ]})
            )
        );
    }
    assert_eq!(
        request_body(endpoint, "POST", put, token, &preferences.to_string()).0,
        200
    );
    (
        account["did"].as_str().expect("DID").to_owned(),
        preferences,
    )
}

#[test]
fn memory_preferences_preserve_order_replace_atomically_and_derive_age() {
    let runtime = start(LocalPdsStorage::Memory);
    check_preferences(runtime.endpoint());
    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");
}

#[test]
fn file_preferences_preserve_order_replace_atomically_derive_age_and_survive_restart() {
    let directory = tempfile::tempdir().expect("directory");
    let runtime = start(LocalPdsStorage::File(directory.path().to_owned()));
    let (did, preferences) = check_preferences(runtime.endpoint());
    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");
    let runtime = start(LocalPdsStorage::File(directory.path().to_owned()));
    let (status, login) = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createSession",
        None,
        r#"{"identifier":"preferences-owner.test","password":"password"}"#,
    );
    assert_eq!(status, 200, "{login}");
    assert_eq!(login["did"], did);
    assert_eq!(
        request(
            runtime.endpoint(),
            "GET",
            "/xrpc/app.bsky.actor.getPreferences",
            login["accessJwt"].as_str(),
            ""
        ),
        (200, preferences)
    );
    runtime.stop_handle().request_stop().expect("stop");
    runtime.join().expect("join");
}

#[test]
fn local_plc_signing_requires_email_delivery() {
    let runtime = start(LocalPdsStorage::Memory);
    let created = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"plc-no-mail.test","email":"plc@example.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(created.0, 200);
    let access = created.1["accessJwt"].as_str().unwrap();
    for route in ["requestPlcOperationSignature", "signPlcOperation"] {
        let response = request(
            runtime.endpoint(),
            "POST",
            &format!("/xrpc/com.atproto.identity.{route}"),
            Some(access),
            if route == "requestPlcOperationSignature" {
                ""
            } else {
                "{}"
            },
        );
        assert_eq!(response.0, 400);
        assert_eq!(response.1["error"], "InvalidRequest");
        assert_eq!(
            response.1["message"],
            "PLC operation token delivery is unavailable"
        );
    }
    runtime.stop_handle().request_stop().unwrap();
    runtime.join().unwrap();
}

#[test]
fn local_plc_update_changes_resolution_and_survives_restart() {
    use neco_atproto_identity::plc::{PlcOperationBuilder, SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_pds::api::PdsSigningKey;
    let data = tempfile::tempdir().unwrap();
    let storage = LocalPdsStorage::File(data.path().to_owned());
    let runtime = start(storage.clone());
    let created = request(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.createAccount",
        None,
        r#"{"handle":"plc-persist.test","password":"correct horse battery staple"}"#,
    );
    assert_eq!(created.0, 200);
    let did = created.1["did"].as_str().unwrap();
    let access = created.1["accessJwt"].as_str().unwrap();
    let deactivated = request_body(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.server.deactivateAccount",
        Some(access),
        "{}",
    );
    assert_eq!(deactivated.0, 200, "{}", deactivated.1);
    let stored: serde_json::Value =
        serde_json::from_slice(&std::fs::read(data.path().join("plc-directory.json")).unwrap())
            .unwrap();
    let genesis = SignedPlcOperation::decode_genesis(
        necoherence::exact_json::parse_json_text(&stored[did][0].to_string()).unwrap(),
        "local directory",
    )
    .unwrap();
    let state = VerifiedPlcState::from_genesis(&genesis).unwrap();
    let signer = PdsSigningKey::from_bytes(
        std::fs::read(data.path().join("plc-signing-key"))
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let genesis_raw: serde_json::Value = serde_json::from_str(
        &necoherence::semantic_codegen_runtime::encode_json(genesis.raw()).unwrap(),
    )
    .unwrap();
    let unsigned = PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .verification_method(
            "atproto",
            genesis_raw["verificationMethods"]["atproto"]
                .as_str()
                .unwrap(),
        )
        .also_known_as("at://plc-persist.test")
        .also_known_as("https://example.test/added-alias")
        .pds_endpoint(runtime.endpoint())
        .build_update(&state)
        .unwrap();
    let operation = unsigned.sign_update(&signer, &state).unwrap();
    let operation_raw: serde_json::Value = serde_json::from_str(
        &necoherence::semantic_codegen_runtime::encode_json(operation.raw()).unwrap(),
    )
    .unwrap();
    let response = request_body(
        runtime.endpoint(),
        "POST",
        "/xrpc/com.atproto.identity.submitPlcOperation",
        Some(access),
        &serde_json::json!({"operation":operation_raw}).to_string(),
    );
    assert_eq!(response.0, 200, "{}", response.1);
    let path = format!("/{}", did.replace(':', "%3A"));
    let response = plc_get(runtime.endpoint(), &path);
    assert_eq!(response.0, 200);
    assert_eq!(
        response.1["alsoKnownAs"][1],
        "https://example.test/added-alias"
    );
    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(data.path().join("plc-directory.json")).unwrap())
            .unwrap();
    assert_eq!(persisted[did].as_array().unwrap().len(), 2);
    runtime.stop_handle().request_stop().unwrap();
    runtime.join().unwrap();
    #[cfg(feature = "test-fixtures")]
    {
        let durable =
            neco_atproto_pds::persistent_state::PersistentStateStore::open(data.path()).unwrap();
        let events = durable.all_events().unwrap();
        assert_eq!(events.last().unwrap().kind(), "#identity");
        let receipt_bytes = durable.get_did_document_receipt(did).unwrap().unwrap();
        let authority: serde_json::Value = serde_json::from_slice(&receipt_bytes).unwrap();
        assert_eq!(authority["did"], did);
    }
    let restarted = start(storage);
    assert_eq!(plc_get(restarted.endpoint(), &path), response);
    restarted.stop_handle().request_stop().unwrap();
    restarted.join().unwrap();
}

#[cfg(feature = "test-fixtures")]
fn read_durable_events(
    directory: &std::path::Path,
) -> Vec<neco_atproto_pds::persistent_state::DurableEvent> {
    let snapshot = tempfile::tempdir().expect("snapshot dir");
    std::fs::copy(
        directory.join("pds-meta.redb"),
        snapshot.path().join("pds-meta.redb"),
    )
    .expect("copy redb snapshot");
    drop(neco_atproto_pds::store_adapter::PdsStoreAdapter::open(snapshot.path()).expect("open"));
    neco_atproto_pds::persistent_state::PersistentStateStore::open(snapshot.path())
        .expect("persistent")
        .all_events()
        .expect("events")
}
