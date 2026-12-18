#![cfg(feature = "test-fixtures")]

//! PDS SDK 新経路の smoke test。
//! 起動した server に `describeServer` を呼び、応答の準拠を確認する。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use neco_atproto_core::Did;
use neco_atproto_pds::PdsBuilder;

fn http_get(url: &str) -> Result<(u16, Vec<u8>), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL: {url}"))?;
    let (host_port, path) = rest
        .split_once('/')
        .map(|(host, path)| (host.to_owned(), format!("/{path}")))
        .unwrap_or_else(|| (rest.to_owned(), "/".to_owned()));
    let mut stream = TcpStream::connect(&host_port).map_err(|err| err.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .map_err(|err| err.to_string())?;
    let host = host_port
        .split_once(':')
        .map(|(host, _)| host)
        .unwrap_or(host_port.as_str());
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    )
    .map_err(|err| err.to_string())?;
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| "HTTP response header terminator not found".to_owned())?;
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|err| err.to_string())?;
    let status = header
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("HTTP status not found: {header}"))?;
    Ok((status, bytes[header_end + 4..].to_vec()))
}

fn wait_ready(endpoint: &str) {
    for _ in 0..100 {
        let url = format!("{endpoint}/xrpc/com.atproto.server.describeServer");
        if http_get(&url)
            .map(|(status, _)| (200..300).contains(&status))
            .unwrap_or(false)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("PdsBuilder server did not become ready");
}

fn spawn_sdk_pds() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let server_did = Did::new("did:web:localhost").expect("did");
    let app = PdsBuilder::new(server_did)
        .jwt_secret([0x42u8; 32])
        .pds_endpoint(format!("http://localhost:{port}"))
        .build_test_fixture();
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve");
    });
    endpoint
}

#[test]
fn describe_server_returns_did_web_localhost() {
    let endpoint = spawn_sdk_pds();
    wait_ready(&endpoint);

    let (status, body) = http_get(&format!(
        "{endpoint}/xrpc/com.atproto.server.describeServer"
    ))
    .expect("GET describeServer");

    assert!(
        (200..300).contains(&status),
        "expected 2xx, got {status}, body={}",
        String::from_utf8_lossy(&body)
    );
    assert!(!body.is_empty(), "response body must not be empty");

    let value: serde_json::Value =
        serde_json::from_slice(&body).expect("response body must be valid JSON");
    assert_eq!(
        value["did"],
        serde_json::Value::String("did:web:localhost".to_owned()),
        "did field must be did:web:localhost, got {value}"
    );
    assert_eq!(
        value["availableUserDomains"],
        serde_json::json!([]),
        "availableUserDomains must default to an empty array, got {value}"
    );
    assert!(
        value.get("contact").is_none(),
        "contact must be omitted unless configured, got {value}"
    );
    assert_eq!(
        value["inviteCodeRequired"],
        serde_json::Value::Bool(false),
        "inviteCodeRequired must be false, got {value}"
    );
}

#[test]
fn describe_server_reports_configured_domains_and_contact_email() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let endpoint = format!("http://127.0.0.1:{port}");
    let server_did = Did::new("did:web:pds.example.com").expect("did");
    let app = PdsBuilder::new(server_did)
        .jwt_secret([0x42u8; 32])
        .pds_endpoint("https://pds.example.com")
        .available_user_domains([".example.com", " .alt.example.com ", ""])
        .contact_email(" ops@example.com ")
        .build_test_fixture();
    thread::spawn(move || {
        app.serve_listener(listener, neco_atproto_pds::stderr_connection_failure_sink())
            .expect("serve");
    });
    wait_ready(&endpoint);

    let (status, body) = http_get(&format!(
        "{endpoint}/xrpc/com.atproto.server.describeServer"
    ))
    .expect("GET describeServer");
    assert!((200..300).contains(&status));
    let value: serde_json::Value =
        serde_json::from_slice(&body).expect("response body must be valid JSON");
    assert_eq!(value["did"], serde_json::json!("did:web:pds.example.com"));
    assert_eq!(
        value["availableUserDomains"],
        serde_json::json!([".example.com", ".alt.example.com"])
    );
    assert_eq!(
        value["contact"],
        serde_json::json!({"email": "ops@example.com"})
    );
}
