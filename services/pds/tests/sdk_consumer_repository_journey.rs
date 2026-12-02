#![cfg(feature = "test-fixtures")]

use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use neco_atproto::{
    credentials::StoredSession, lexicon, permission::ExactJson, sdk, Client, ExecutionContext,
    RouteRole, RouteSelection, SessionTokenPurpose,
};
use neco_atproto_core::{AtUri, Did, Nsid};
use neco_atproto_pds::PdsBuilder;
use neco_atproto_xrpc::{HttpHostAdapter, OperationExecutor};
use necoherence::network_effect::HostConfiguration;

fn spawn_pds() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind PDS listener");
    let endpoint = format!(
        "http://{}",
        listener.local_addr().expect("PDS listener address")
    );
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("PDS DID"))
        .jwt_secret([0x73; 32])
        .pds_endpoint(&endpoint)
        .build_test_fixture();
    thread::spawn(move || app.serve_listener(listener).expect("serve PDS"));
    endpoint
}

fn host_transport(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        endpoint,
        "pds-sdk-consumer-test@1",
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
) -> ExecutionContext<'a> {
    let route =
        RouteSelection::new(transport.endpoint(), RouteRole::PdsRepository).expect("PDS route");
    ExecutionContext::bearer(route, transport, session, SessionTokenPurpose::Access)
        .expect("bearer context")
}

fn string(value: &Option<ExactJson>) -> &str {
    match value {
        Some(ExactJson::Str(value)) => value,
        _ => panic!("required SDK string output"),
    }
}

fn wait_ready(endpoint: &str) {
    let client = Client::new().expect("SDK client");
    for _ in 0..100 {
        let mut transport = host_transport(endpoint);
        if sdk::describe_server(
            &client,
            &mut anonymous(&mut transport, RouteRole::PdsAccount),
        )
        .is_ok()
        {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("PDS did not become ready");
}

#[test]
fn sdk_consumer_authenticates_and_mutates_a_real_pds_repository() {
    let endpoint = spawn_pds();
    wait_ready(&endpoint);
    let client = Client::new().expect("SDK client");
    let mut transport = host_transport(&endpoint);
    let account = sdk::create_account(
        &client,
        &mut anonymous(&mut transport, RouteRole::PdsAccount),
        lexicon::com_atproto_server_createAccount__defs_main_input_schema {
            did: None,
            email: None,
            handle: Some(ExactJson::Str("sdk-consumer.test".into())),
            inviteCode: None,
            password: Some(ExactJson::Str("secret".into())),
            plcOp: None,
            recoveryKey: None,
            verificationCode: None,
            verificationPhone: None,
            extras: Vec::new(),
        },
    )
    .expect("create PDS account")
    .output;
    let session = StoredSession::bearer(
        Did::new(string(&account.did)).expect("account DID"),
        url::Url::parse(&endpoint).expect("PDS URL"),
        string(&account.accessJwt).into(),
        Some(string(&account.refreshJwt).into()),
    )
    .expect("stored session");
    let collection = Nsid::new("app.bsky.feed.post").expect("post collection");
    let record = serde_json::from_value(serde_json::json!({
        "$type": "app.bsky.feed.post", "text": "SDK consumer post",
        "createdAt": "2026-08-10T00:00:00Z",
    }))
    .expect("exact post JSON");
    let created = sdk::create_record(
        &client,
        &mut bearer(&mut transport, &session),
        lexicon::com_atproto_repo_createRecord__defs_main_input_schema {
            repo: account.did.clone(),
            collection: Some(ExactJson::Str(collection.as_str().into())),
            record: Some(record),
            rkey: None,
            validate: None,
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .expect("create post through SDK")
    .output;
    let uri = AtUri::new(string(&created.uri)).expect("created AT URI");
    assert_eq!(uri.authority().as_str(), string(&account.did));
    assert_eq!(uri.collection(), Some(&collection));
    let record_key = uri.record_key().expect("created URI record key");
    let described = sdk::describe_repo(
        &client,
        &mut anonymous(&mut transport, RouteRole::PdsPublic),
        lexicon::com_atproto_repo_describeRepo__defs_main_parameters {
            repo: account.did.clone(),
            extras: Vec::new(),
        },
    )
    .expect("describe repository through SDK")
    .output;
    assert_eq!(string(&described.did), string(&account.did));
    assert_eq!(string(&described.handle), string(&account.handle));
    let Some(ExactJson::Arr(collections)) = described.collections else {
        panic!("repository collections");
    };
    assert!(collections
        .iter()
        .any(|value| value == &ExactJson::Str(collection.as_str().into())));
    sdk::delete_record(
        &client,
        &mut bearer(&mut transport, &session),
        lexicon::com_atproto_repo_deleteRecord__defs_main_input_schema {
            repo: account.did,
            collection: Some(ExactJson::Str(collection.as_str().into())),
            rkey: Some(ExactJson::Str(record_key.as_str().into())),
            swapRecord: created.cid,
            swapCommit: None,
            extras: Vec::new(),
        },
    )
    .expect("delete record through SDK");
}
