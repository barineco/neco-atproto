#![cfg(feature = "test-fixtures")]

use futures_util::StreamExt;
use neco_atproto_core::Did;
use neco_atproto_pds::{PdsApp, PdsBuilder};
use neco_atproto_relay::{BgsApp, BgsBuilder};
use neco_atproto_server_core::json::JsonValueExt;
use neco_atproto_sync::decode::{split_frame, SyncEvent};
use necoherence::exact_json::JsonValue;
use reqwest::StatusCode;
use tokio::time::{sleep, timeout, Duration};

const TEST_SERVER_DID: &str = "did:plc:testserver";

struct TestServer {
    base_url: String,
    ws_url: String,
    client: reqwest::Client,
    _task: std::thread::JoinHandle<()>,
}

async fn spawn_pds(app: PdsApp) -> TestServer {
    spawn_server(
        app,
        "/xrpc/com.atproto.server.describeServer",
        "PDS test server did not start",
    )
    .await
}

async fn spawn_bgs(app: BgsApp) -> TestServer {
    spawn_server(
        app,
        "/xrpc/com.atproto.sync.listHosts",
        "BGS test server did not start",
    )
    .await
}

async fn spawn_server<T>(app: T, probe_path: &str, message: &str) -> TestServer
where
    T: ServeApp + Send + 'static,
{
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test port");
    let addr = listener.local_addr().expect("local addr");
    drop(listener);

    let task = std::thread::spawn(move || {
        let _ = app.serve(addr);
    });

    let client = reqwest::Client::new();
    let base_url = format!("http://{addr}");
    let ws_url = format!("ws://{addr}");
    for _ in 0..20 {
        if client
            .get(format!("{base_url}{probe_path}"))
            .send()
            .await
            .is_ok()
        {
            return TestServer {
                base_url,
                ws_url,
                client,
                _task: task,
            };
        }
        sleep(Duration::from_millis(20)).await;
    }

    panic!("{message}");
}

trait ServeApp {
    fn serve(self, addr: std::net::SocketAddr) -> Result<(), String>;
}

impl ServeApp for BgsApp {
    fn serve(self, addr: std::net::SocketAddr) -> Result<(), String> {
        BgsApp::serve(
            self,
            addr,
            neco_atproto_relay::stderr_connection_failure_sink(),
        )
    }
}

impl ServeApp for PdsApp {
    fn serve(self, addr: std::net::SocketAddr) -> Result<(), String> {
        PdsApp::serve(
            self,
            addr,
            neco_atproto_pds::stderr_connection_failure_sink(),
        )
        .map_err(|error| format!("{error:?}"))
    }
}

async fn body_json(resp: reqwest::Response) -> JsonValue {
    let bytes = resp.bytes().await.expect("response bytes");
    let text = std::str::from_utf8(&bytes).expect("utf8 body");
    necoherence::exact_json::parse_json_text(text).expect("json body")
}

async fn create_account(
    server: &TestServer,
    handle: &str,
    password: &str,
) -> (String, String, String) {
    let body = JsonValue::Obj(vec![
        ("handle".to_owned(), JsonValue::Str(handle.to_owned())),
        ("password".to_owned(), JsonValue::Str(password.to_owned())),
    ]);
    let resp = server
        .client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            server.base_url
        ))
        .header("content-type", "application/json")
        .body(
            necoherence::semantic_codegen_runtime::encode_json(&body)
                .expect("encode createAccount")
                .into_bytes(),
        )
        .send()
        .await
        .expect("createAccount response");
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    (
        json.get("accessJwt")
            .and_then(|value| value.as_str())
            .expect("accessJwt")
            .to_owned(),
        json.get("refreshJwt")
            .and_then(|value| value.as_str())
            .expect("refreshJwt")
            .to_owned(),
        json.get("did")
            .and_then(|value| value.as_str())
            .expect("did")
            .to_owned(),
    )
}

async fn create_session(server: &TestServer, identifier: &str, password: &str) -> (String, String) {
    let body = JsonValue::Obj(vec![
        (
            "identifier".to_owned(),
            JsonValue::Str(identifier.to_owned()),
        ),
        ("password".to_owned(), JsonValue::Str(password.to_owned())),
    ]);
    let resp = server
        .client
        .post(format!(
            "{}/xrpc/com.atproto.server.createSession",
            server.base_url
        ))
        .header("content-type", "application/json")
        .body(
            necoherence::semantic_codegen_runtime::encode_json(&body)
                .expect("encode createSession")
                .into_bytes(),
        )
        .send()
        .await
        .expect("createSession response");
    assert_eq!(resp.status(), StatusCode::OK);
    let json = body_json(resp).await;
    (
        json.get("accessJwt")
            .and_then(|value| value.as_str())
            .expect("accessJwt")
            .to_owned(),
        json.get("refreshJwt")
            .and_then(|value| value.as_str())
            .expect("refreshJwt")
            .to_owned(),
    )
}

async fn create_repo_record(
    server: &TestServer,
    access: &str,
    repo: &str,
    rkey: &str,
    text: &str,
) -> reqwest::Response {
    let body = JsonValue::Obj(vec![
        ("repo".to_owned(), JsonValue::Str(repo.to_owned())),
        (
            "collection".to_owned(),
            JsonValue::Str("app.bsky.feed.post".to_owned()),
        ),
        ("rkey".to_owned(), JsonValue::Str(rkey.to_owned())),
        (
            "record".to_owned(),
            JsonValue::Obj(vec![
                (
                    "$type".to_owned(),
                    JsonValue::Str("app.bsky.feed.post".to_owned()),
                ),
                ("text".to_owned(), JsonValue::Str(text.to_owned())),
                (
                    "createdAt".to_owned(),
                    JsonValue::Str("2026-10-15T00:00:00Z".to_owned()),
                ),
            ]),
        ),
    ]);

    server
        .client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            server.base_url
        ))
        .bearer_auth(access)
        .header("content-type", "application/json")
        .body(
            necoherence::semantic_codegen_runtime::encode_json(&body)
                .expect("encode createRecord")
                .into_bytes(),
        )
        .send()
        .await
        .expect("createRecord response")
}

#[tokio::test]
async fn e2e_pds_bgs_subscriber_pipeline_replays_commit_and_lists_host() {
    let pds = spawn_pds(
        PdsBuilder::new(Did::new(TEST_SERVER_DID).expect("server did"))
            .jwt_secret([0xAB; 32])
            .pds_endpoint("https://pds.test")
            .enable_firehose()
            .build_test_fixture(),
    )
    .await;

    let request = neco_atproto::Client::new()
        .expect("SDK")
        .subscription_request(
            neco_atproto::subscription::SubscriptionEndpoint::development(&pds.ws_url)
                .expect("endpoint"),
            neco_atproto::subscription::SubscribeReposParameters {
                cursor: None,
                extras: vec![],
            },
        )
        .expect("request");
    let bgs_builder = BgsBuilder::new(request).with_host(pds.base_url.clone(), TEST_SERVER_DID);
    let (bgs_app, bgs_state) = bgs_builder.build_app_with_state();
    let bus = bgs_state.event_bus().clone();
    let control = neco_atproto::subscription::SubscriptionControl::default();
    let consumer = bgs_builder.start_consumer(bus, control.clone());
    let bgs = spawn_bgs(bgs_app).await;

    sleep(Duration::from_millis(100)).await;

    let (_access, _refresh, did) = create_account(&pds, "alice.test", "password123").await;
    let (access, _refresh) = create_session(&pds, "alice.test", "password123").await;
    let resp = create_repo_record(&pds, &access, &did, "e2e0", "hello bgs").await;
    assert_eq!(resp.status(), StatusCode::OK);

    let (mut ws, _) = tokio_tungstenite::connect_async(format!(
        "{}/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
        bgs.ws_url
    ))
    .await
    .expect("connect BGS subscribeRepos");

    for (index, kind) in ["identity", "account", "commit", "sync"]
        .into_iter()
        .enumerate()
    {
        let message = timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("creation replay timeout")
            .expect("creation replay slot")
            .expect("creation replay message");
        let tungstenite::Message::Binary(bytes) = message else {
            panic!("expected binary creation event");
        };
        let event = SyncEvent::decode(split_frame(&bytes).expect("creation frame"))
            .expect("creation event");
        assert_eq!(
            event.cursor().expect("creation cursor").as_u64(),
            index as u64 + 1
        );
        match (kind, event) {
            ("identity", SyncEvent::Identity(event)) => assert_eq!(event.did().as_str(), did),
            ("account", SyncEvent::Account(event)) => {
                assert_eq!(event.did().as_str(), did);
                assert!(event.active());
            }
            ("commit", SyncEvent::Commit(event)) => {
                assert_eq!(event.repo().as_str(), did);
                assert!(event.ops().is_empty());
            }
            ("sync", SyncEvent::Sync(event)) => assert_eq!(event.did().as_str(), did),
            (_, event) => panic!("expected {kind}, got {event:?}"),
        }
    }

    let message = timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("firehose timeout")
        .expect("firehose message slot")
        .expect("firehose message");
    let tungstenite::Message::Binary(bytes) = message else {
        panic!("expected binary firehose frame");
    };
    let raw = split_frame(&bytes).expect("split frame");
    let commit = match SyncEvent::decode(raw).expect("decode firehose frame") {
        SyncEvent::Commit(commit) => commit,
        other => panic!("expected commit event, got {other:?}"),
    };

    assert_eq!(commit.repo().as_str(), did);
    assert_eq!(commit.ops().len(), 1);
    assert_eq!(commit.ops()[0].path(), "app.bsky.feed.post/e2e0");

    let list_hosts = bgs
        .client
        .get(format!("{}/xrpc/com.atproto.sync.listHosts", bgs.base_url))
        .send()
        .await
        .expect("listHosts response");
    assert_eq!(list_hosts.status(), StatusCode::OK);
    let list_json = body_json(list_hosts).await;
    let hosts = list_json
        .get("hosts")
        .and_then(|value| value.as_array())
        .expect("hosts array");
    assert!(hosts.iter().any(|host| {
        host.get("hostname").and_then(|value| value.as_str()) == Some(pds.base_url.as_str())
    }));
    control.cancellation().cancel();
    consumer.join().expect("worker join").expect("worker stop");
}

#[tokio::test]
async fn e2e_bgs_commit_indexes_record_in_datum() {
    use neco_atproto_datum::{IndexQuery, IndexStore, MstIndexStore};
    use std::sync::{Arc, Mutex};

    let datum_index = Arc::new(Mutex::new(MstIndexStore::new()));

    let pds = spawn_pds(
        PdsBuilder::new(Did::new(TEST_SERVER_DID).expect("server did"))
            .jwt_secret([0xAB; 32])
            .pds_endpoint("https://pds.test")
            .enable_firehose()
            .build_test_fixture(),
    )
    .await;

    let request = neco_atproto::Client::new()
        .expect("SDK")
        .subscription_request(
            neco_atproto::subscription::SubscriptionEndpoint::development(&pds.ws_url)
                .expect("endpoint"),
            neco_atproto::subscription::SubscribeReposParameters {
                cursor: None,
                extras: vec![],
            },
        )
        .expect("request");
    let bgs_builder = BgsBuilder::new(request)
        .with_host(pds.base_url.clone(), TEST_SERVER_DID)
        .with_datum_index(datum_index.clone());

    let (bgs_app, _bgs_state) = bgs_builder.build_app_with_state();
    let bus = _bgs_state.event_bus().clone();
    let control = neco_atproto::subscription::SubscriptionControl::default();
    let consumer = bgs_builder.start_consumer(bus, control.clone());
    let _bgs = spawn_bgs(bgs_app).await;

    sleep(Duration::from_millis(100)).await;

    let (_access, _refresh, did) = create_account(&pds, "datum-user.test", "password123").await;
    let (access, _refresh) = create_session(&pds, "datum-user.test", "password123").await;
    let resp = create_repo_record(&pds, &access, &did, "datum0", "datum index test").await;
    assert_eq!(resp.status(), StatusCode::OK, "createRecord が成功すべき");

    sleep(Duration::from_millis(500)).await;

    let entries = {
        let guard = datum_index.lock().expect("datum index lock");
        guard
            .query(&IndexQuery {
                repo: did.clone(),
                index_name: "app.bsky.feed.post".to_owned(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .expect("datum index query")
    };

    assert!(
        !entries.is_empty(),
        "datum index に app.bsky.feed.post の entry が存在すべき"
    );
    assert!(
        entries.iter().any(|e| e.rkey == "datum0"),
        "rkey=datum0 が datum index に存在すべき: {:?}",
        entries.iter().map(|e| e.rkey.as_str()).collect::<Vec<_>>()
    );
    control.cancellation().cancel();
    consumer.join().expect("worker join").expect("worker stop");
}

mod tungstenite {
    pub use tokio_tungstenite::tungstenite::Message;
}
