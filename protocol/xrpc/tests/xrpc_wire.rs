use neco_atproto_core::Nsid;
use neco_atproto_xrpc::transport::{RawHeaderField, RawHttpResponse};
use neco_atproto_xrpc::*;
use necoherence::network_effect::HostConfiguration;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn request(method: XrpcMethod, body: XrpcBody) -> XrpcRequest {
    XrpcRequest::new(
        Nsid::new("Com.Example.test").unwrap(),
        method,
        vec![
            (
                "q".into(),
                QueryValue::Repeated(vec![
                    QueryValue::String("日本 語".into()),
                    QueryValue::String("a+b".into()),
                ]),
            ),
            ("ok".into(), QueryValue::Boolean(true)),
        ],
        body,
        vec![("X-Test".into(), b"secret-header".to_vec())],
    )
    .unwrap()
}

fn raw(status: u16, media: Option<&str>, body: &[u8]) -> RawHttpResponse {
    RawHttpResponse {
        status: status.into(),
        headers: media
            .into_iter()
            .map(|media| RawHeaderField {
                name: "Content-Type".into(),
                value: media.as_bytes().to_vec(),
            })
            .chain(std::iter::once(RawHeaderField {
                name: "WWW-Authenticate".into(),
                value: b"secret-header".to_vec(),
            }))
            .collect(),
        body: body.to_vec(),
    }
}

#[test]
fn typed_wire_owns_path_query_body_and_headers() {
    let q = request(XrpcMethod::Query, XrpcBody::Absent);
    let wire = build_wire("https://peer.example", &q).unwrap();
    assert_eq!(wire.method, "GET");
    assert_eq!(wire.target, "https://peer.example/xrpc/com.example.test?q=%E6%97%A5%E6%9C%AC%20%E8%AA%9E&q=a%2Bb&ok=true");
    assert!(wire.body.is_empty());
    assert!(build_wire("https://peer.example/prefix", &q).is_err());
    assert!(XrpcRequest::new(
        Nsid::new("com.example.test").unwrap(),
        XrpcMethod::Query,
        vec![],
        XrpcBody::Encoded {
            media_type: "application/json".into(),
            bytes: b"{}".to_vec()
        },
        vec![]
    )
    .is_err());
    let p = request(
        XrpcMethod::Procedure,
        XrpcBody::Encoded {
            media_type: "application/octet-stream".into(),
            bytes: vec![0, 255],
        },
    );
    let wire = build_wire("https://peer.example", &p).unwrap();
    assert_eq!(wire.method, "POST");
    assert_eq!(wire.body, vec![0, 255]);
    assert_eq!(wire.headers.last().unwrap().name, "Content-Type");
}

#[test]
fn response_conditions_preserve_raw_evidence_and_safe_format() {
    let operation = Nsid::new("com.example.test").unwrap();
    for (status, media, body, kind) in [
        (
            401,
            Some("application/json"),
            b"{\"error\":\"AuthRequired\",\"message\":\"secret-body\"}".as_slice(),
            XrpcFailureKind::Remote,
        ),
        (
            429,
            Some("application/json"),
            b"{\"error\":\"UnknownFutureError\"}".as_slice(),
            XrpcFailureKind::Remote,
        ),
        (
            502,
            Some("text/html"),
            b"<html>secret-body</html>".as_slice(),
            XrpcFailureKind::Http,
        ),
        (
            400,
            Some("application/json"),
            b"{".as_slice(),
            XrpcFailureKind::Http,
        ),
    ] {
        let observation = raw(status, media, body);
        let failure = decode_response(&operation, "peer-origin", observation.clone()).unwrap_err();
        assert_eq!(failure.kind(), kind);
        assert_eq!(failure.operation(), operation.as_str());
        assert_eq!(failure.origin(), "peer-origin");
        assert_eq!(failure.response_observation(), Some(&observation));
        let text = format!("{failure:?} {failure}");
        assert!(!text.contains("secret-header"));
        assert!(!text.contains("secret-body"));
    }
    let response = decode_response(&operation, "peer", raw(204, None, b"")).unwrap();
    response.decode_unit().unwrap();
    assert!(response.decode_json::<serde_json::Value>().is_err());
    let response = decode_response(
        &operation,
        "peer",
        raw(200, Some("application/octet-stream"), &[0, 255]),
    )
    .unwrap();
    assert_eq!(
        response.decode_binary("application/octet-stream").unwrap(),
        &[0, 255]
    );
    let response = decode_response(
        &operation,
        "peer",
        raw(
            200,
            Some("application/json; charset=utf-8"),
            b"{\"ok\":true}",
        ),
    )
    .unwrap();
    assert_eq!(
        response.decode_json::<serde_json::Value>().unwrap()["ok"],
        true
    );
}

#[test]
fn controlled_peer_observes_actual_wire_and_remote_receipt() {
    for method in [XrpcMethod::Query, XrpcMethod::Procedure] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let body = if method == XrpcMethod::Query {
            XrpcBody::Absent
        } else {
            XrpcBody::Encoded {
                media_type: "application/octet-stream".into(),
                bytes: vec![0, 255],
            }
        };
        let request = request(method, body);
        let expected = build_wire(&endpoint, &request).unwrap();
        let worker = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 1024];
            let header_end = loop {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
                if let Some(i) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let headers = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
            let len = headers
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while bytes.len() < header_end + len {
                let n = socket.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            socket.write_all(b"HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 7\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"RateLimited\"}").unwrap();
            (headers, bytes[header_end..].to_vec())
        });
        let mut adapter = HttpHostAdapter::new(
            &endpoint,
            "controlled peer",
            HostConfiguration {
                request_body_limit: 4096u16.into(),
                response_body_limit: 4096u16.into(),
                cancellation: None,
                monotonic_clock: None,
            },
        );
        let failure = execute_xrpc(&mut adapter, &request).unwrap_err();
        let (headers, body) = worker.join().unwrap();
        assert!(headers.starts_with(&format!(
            "{} {} HTTP/1.1\r\n",
            expected.method,
            expected.target.strip_prefix(&endpoint).unwrap()
        )));
        assert!(headers
            .to_ascii_lowercase()
            .contains("x-test: secret-header"));
        assert_eq!(body, expected.body);
        assert_eq!(failure.kind(), XrpcFailureKind::Remote);
        assert_eq!(failure.remote_error().unwrap().0, "RateLimited");
        assert!(failure
            .response_observation()
            .unwrap()
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("retry-after")));
    }
}

#[test]
fn lower_transport_failure_retains_outcome_and_origin() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let mut adapter = HttpHostAdapter::new(
        &endpoint,
        "closed controlled peer",
        HostConfiguration {
            request_body_limit: 4096u16.into(),
            response_body_limit: 4096u16.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    );
    let request = request(XrpcMethod::Query, XrpcBody::Absent);
    let failure = execute_xrpc(&mut adapter, &request).unwrap_err();
    assert_eq!(failure.kind(), XrpcFailureKind::Transport);
    assert_eq!(failure.operation(), request.operation().as_str());
    assert_eq!(failure.origin(), endpoint);
    assert_eq!(failure.locator(), "network");
    assert!(matches!(
        failure.network_outcome(),
        Some(necoherence::network_effect::NetworkOutcome::Failed { .. })
    ));
    assert!(failure.response_observation().is_none());
    assert!(!format!("{failure:?}").contains("secret-header"));
}

#[test]
fn typed_endpoint_codec_materializes_defaults_and_preserves_decode_cause() {
    fn encode(limit: &Option<i64>) -> Result<XrpcRequest, XrpcFailure> {
        XrpcRequest::new(
            Nsid::new("com.example.test").unwrap(),
            XrpcMethod::Query,
            vec![("limit".to_owned(), QueryValue::Integer(limit.unwrap_or(50)))],
            XrpcBody::Absent,
            vec![],
        )
    }
    fn decode(response: &XrpcResponse) -> Result<serde_json::Value, XrpcFailure> {
        response.decode_json()
    }
    let endpoint = EndpointFns::new("com.example.test", encode, decode);
    let request = (endpoint.request)(&None).unwrap();
    assert_eq!(request.operation().as_str(), endpoint.id());
    assert_eq!(
        build_wire("https://peer.example", &request).unwrap().target,
        "https://peer.example/xrpc/com.example.test?limit=50"
    );
    let response = decode_response(
        request.operation(),
        "supplied raw response",
        raw(200, Some("application/json"), b"{"),
    )
    .unwrap();
    let failure = (endpoint.decode)(&response).unwrap_err();
    assert_eq!(failure.kind(), XrpcFailureKind::Decode);
    assert_eq!(failure.locator(), "body");
    assert!(failure.codec_cause().is_some());
    assert_eq!(failure.response_observation(), Some(response.observation()));
    for media in [
        "text/plain; charset=utf-8",
        "multipart/form-data; boundary=\"quoted;boundary\"",
    ] {
        let request = XrpcRequest::new(
            Nsid::new("com.example.test").unwrap(),
            XrpcMethod::Procedure,
            vec![],
            XrpcBody::Encoded {
                media_type: media.to_owned(),
                bytes: b"body".to_vec(),
            },
            vec![],
        )
        .unwrap();
        let wire = build_wire("https://peer.example", &request).unwrap();
        assert_eq!(wire.headers[0].value, media.as_bytes());
    }
}

#[test]
fn invalid_endpoint_failure_exposes_only_safe_origin() {
    use std::error::Error;
    let request = request(XrpcMethod::Query, XrpcBody::Absent);
    for (endpoint, expected_origin) in [
        ("credential-canary", "endpoint-input"),
        (
            "https://user:credential-canary@peer.example",
            "https://peer.example",
        ),
        (
            "https://peer.example?token=credential-canary",
            "https://peer.example",
        ),
        ("mailto:credential-canary", "endpoint-input"),
    ] {
        let failure = build_wire(endpoint, &request).unwrap_err();
        assert_eq!(failure.origin(), expected_origin);
        let public = format!(
            "{failure:?} {failure} {} {:?} {:?}",
            failure.origin(),
            failure.witness(),
            failure.source()
        );
        assert!(!public.contains("credential-canary"));
    }
    let wire = build_wire("https://peer.example", &request).unwrap();
    assert!(wire.target.starts_with("https://peer.example/xrpc/"));
}
