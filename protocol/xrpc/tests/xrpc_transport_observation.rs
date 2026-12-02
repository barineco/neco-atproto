use neco_atproto_core::Nsid;
use neco_atproto_xrpc::{execute_xrpc, HttpHostAdapter, XrpcBody, XrpcMethod, XrpcRequest};
use necoherence::network_effect::HostConfiguration;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn controlled_peer_preserves_ordered_repeated_standard_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut received = Vec::new();
        let mut buf = [0; 1024];
        while !received.windows(4).any(|w| w == b"\r\n\r\n") {
            let count = stream.read(&mut buf).unwrap();
            assert!(count > 0);
            received.extend_from_slice(&buf[..count]);
        }
        let request = String::from_utf8(received).unwrap();
        let values: Vec<String> = request
            .lines()
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("accept")
                    .then(|| value.trim().to_owned())
            })
            .collect();
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .unwrap();
        values
    });
    let headers = vec![
        ("Accept".to_owned(), b"application/json".to_vec()),
        ("Accept".to_owned(), b"application/cbor".to_vec()),
    ];
    let request = XrpcRequest::new(
        Nsid::new("com.example.test").unwrap(),
        XrpcMethod::Query,
        vec![],
        XrpcBody::Absent,
        headers.clone(),
    )
    .unwrap();
    let mut executor = HttpHostAdapter::new(
        &endpoint,
        "repeated header peer",
        HostConfiguration {
            request_body_limit: 4096u16.into(),
            response_body_limit: 4096u16.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    );
    execute_xrpc(&mut executor, &request)
        .unwrap()
        .decode_unit()
        .unwrap();
    let observed = peer.join().unwrap();
    let expected: Vec<String> = headers
        .into_iter()
        .map(|(_, value)| String::from_utf8(value).unwrap())
        .collect();
    assert_eq!(
        observed, expected,
        "the supplier HTTP adapter must preserve both ordered header entries"
    );
}
