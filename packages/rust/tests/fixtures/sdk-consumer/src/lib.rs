#![cfg_attr(not(test), allow(dead_code))]

use neco_atproto::{
    lexicon::com_atproto_identity_resolveHandle__defs_main_parameters, resolve_handle, Client,
    ExecutionContext, ExecutionEvidence, RouteRole, RouteSelection,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::{exact_json::JsonValue, network_effect::HostConfiguration};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

#[test]
fn consumer_executes_native_query_through_public_client() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).unwrap();
            assert!(read > 0);
            request.extend_from_slice(&buffer[..read]);
        }
        assert!(String::from_utf8_lossy(&request).starts_with(
            "GET /xrpc/com.atproto.identity.resolveHandle?handle=alice.test HTTP/1.1"
        ));
        let body = br#"{"did":"did:plc:alice"}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
    });
    let client = Client::new().unwrap();
    let mut transport = HttpHostAdapter::new(
        &endpoint,
        "sdk-consumer@1",
        HostConfiguration {
            request_body_limit: 1024u16.into(),
            response_body_limit: 4096u16.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    );
    let mut context = ExecutionContext::anonymous(
        RouteSelection::new(&endpoint, RouteRole::PdsPublic).unwrap(),
        &mut transport,
    )
    .unwrap();
    let response = resolve_handle(
        &client,
        &mut context,
        com_atproto_identity_resolveHandle__defs_main_parameters {
            handle: Some(JsonValue::Str("alice.test".into())),
            extras: vec![],
        },
    )
    .unwrap();
    assert_eq!(
        response.output.did,
        Some(JsonValue::Str("did:plc:alice".into()))
    );
    let ExecutionEvidence::Network(execution) = response.execution else {
        panic!("network evidence must remain available")
    };
    assert_eq!(execution.issued_command_count, 1);
    assert_eq!(execution.ledger_record_count, 1);
    peer.join().unwrap();
}
