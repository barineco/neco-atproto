use neco_atproto_core::Did;
use neco_atproto_identity::{
    IdentityFailureKind, IdentityTransport, StandardIdentityTransport, IDENTITY_HTTP_BODY_LIMITS,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::network_effect::HostConfiguration;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn executor(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        endpoint,
        "DID peer",
        HostConfiguration {
            request_body_limit: IDENTITY_HTTP_BODY_LIMITS.0.into(),
            response_body_limit: IDENTITY_HTTP_BODY_LIMITS.1.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    )
}

fn web(host: &str) -> HttpHostAdapter {
    let scheme = if host.split(':').next() == Some("localhost") {
        "http"
    } else {
        "https"
    };
    executor(&format!("{scheme}://{host}"))
}

fn peer(status: u16, body: &[u8]) -> (String, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let body = body.to_vec();
    let task = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|part| part == b"\r\n\r\n") {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buffer[..n]);
        }
        write!(stream, "HTTP/1.1 {status} Response\r\nLocation: http://localhost:1/redirected\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
        stream.write_all(&body).unwrap();
        String::from_utf8(request).unwrap()
    });
    (endpoint, task)
}

#[test]
fn plc_status_failures_preserve_http_status_and_body_without_redirects() {
    let did = Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    for (status, expected) in [
        (404, IdentityFailureKind::DidNotFound),
        (500, IdentityFailureKind::ResolutionFailure),
        (302, IdentityFailureKind::ResolutionFailure),
    ] {
        let body = b"{\"message\":\"directory response\"}";
        let (endpoint, task) = peer(status, body);
        let mut transport = StandardIdentityTransport::new(
            executor("http://localhost:1"),
            executor(&endpoint),
            web,
        );
        let failure = transport.resolve_did(&did).unwrap_err();
        assert_eq!(failure.kind(), expected);
        assert_eq!(
            failure.http_observation().unwrap().status.to_u64(),
            Some(u64::from(status))
        );
        assert_eq!(failure.raw_observation(), Some(body.as_slice()));
        assert!(task
            .join()
            .unwrap()
            .starts_with("GET /did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\n"));
    }
}

#[test]
fn web_decodes_hostname_and_port_and_returns_document_directly() {
    let body = b"{\"id\":\"did:web:localhost\"}";
    let (endpoint, task) = peer(200, body);
    let host = endpoint
        .strip_prefix("http://")
        .unwrap()
        .replace(':', "%3A");
    let did = Did::new(format!("did:web:{host}")).unwrap();
    let mut transport = StandardIdentityTransport::new(
        executor("http://localhost:1"),
        executor("http://localhost:1"),
        web,
    );
    let observation = transport.resolve_did(&did).unwrap();
    assert_eq!(observation.raw(), body);
    assert_eq!(
        observation.origin(),
        format!("{endpoint}/.well-known/did.json")
    );
    let request = task.join().unwrap();
    assert!(request.starts_with("GET /.well-known/did.json HTTP/1.1\r\n"));
    assert!(request
        .to_ascii_lowercase()
        .contains("accept: application/did+ld+json,application/json\r\n"));
}

#[test]
fn web_paths_and_other_methods_are_unsupported_before_network_execution() {
    let mut transport = StandardIdentityTransport::new(
        executor("http://localhost:1"),
        executor("http://localhost:1"),
        web,
    );
    for input in ["did:web:example.com:path", "did:key:z123"] {
        assert_eq!(
            transport
                .resolve_did(&Did::new(input).unwrap())
                .unwrap_err()
                .kind(),
            IdentityFailureKind::UnsupportedMethod
        );
    }
}
