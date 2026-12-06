use neco_atproto::{
    goals::{GoalInput, GoalInputs, GoalValue, RecipeId},
    lexicon, AtprotoClient, ClientFailure,
};
use necoherence::exact_json::JsonValue;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;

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
    let client = AtprotoClient::new(&server.endpoint).unwrap();
    assert!(client.session().is_none());

    assert!(matches!(
        client.create_post("blocked", None),
        Err(ClientFailure::MissingSession(_))
    ));
    assert!(server.observed.lock().unwrap().is_empty());

    let (authed, session) = client.login("alice.test", "app-password").unwrap();
    assert!(client.session().is_none());
    assert_eq!(session.did, "did:plc:alice");
    assert_eq!(session.handle, "alice.test");
    assert_eq!(authed.session(), Some(&session));
    assert!(!format!("{session:?}").contains("access-tok"));

    let profile = authed.get_profile("alice.test").unwrap();
    assert_eq!(profile.did, "did:plc:alice");
    assert_eq!(profile.handle, "alice.test");
    assert_eq!(profile.displayName.as_deref(), Some("Alice"));

    let timeline = authed.get_timeline(Some(10), None).unwrap();
    assert!(timeline.feed.is_empty());

    let post = authed
        .create_post("Hello AT Protocol!", Some("2026-12-04T00:00:00Z"))
        .unwrap();
    assert_eq!(post.uri, "at://did:plc:alice/app.bsky.feed.post/3k2post");
    assert_eq!(
        post.cid,
        "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let thread = authed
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

    assert!(matches!(
        authed.get_profile("invalid-profile.test"),
        Err(ClientFailure::Sdk(_))
    ));

    let resolved = client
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
        serde_json::to_value(&resolved).unwrap()["did"],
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
    let recipe_out = client
        .run_recipe(RecipeId::ProfileCurrentWithLogin, recipe_inputs)
        .unwrap();
    assert!(matches!(recipe_out.value, GoalValue::ProfileCurrent(_)));

    assert!(matches!(
        client.login("alice.test", "bad-password"),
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
