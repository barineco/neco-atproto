use neco_atproto_core::Handle;
use neco_atproto_identity::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};
use neco_atproto_identity::plc::{PlcOperationBuilder, PlcSigner, VerifiedPlcState};
use neco_atproto_identity::plc_directory::*;
use neco_atproto_identity::{IdentityFailure, IdentityFailureKind};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::network_effect::HostConfiguration;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

struct Signer {
    secret: neco_secp::SecretKey,
    key: String,
}
impl Signer {
    fn new() -> Self {
        let secret = neco_secp::SecretKey::from_bytes([17; 32]).unwrap();
        let bytes: [u8; 33] = secret.public_key().unwrap().to_sec1_bytes();
        let key = encode_did_key(&ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes).unwrap());
        Self { secret, key }
    }
}
impl PlcSigner for Signer {
    fn did_key(&self) -> &str {
        &self.key
    }
    fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        self.secret
            .sign_ecdsa_prehash(*digest)
            .map(|v| v.to_bytes())
            .map_err(|e| {
                IdentityFailure::new(
                    IdentityFailureKind::Signature,
                    "sign",
                    "test key",
                    "signature",
                    format!("{e:?}"),
                )
            })
    }
}

#[test]
fn controlled_directory_receipt_is_distinct_from_local_signature() {
    let signer = Signer::new();
    let genesis = PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .verification_method("atproto", signer.did_key())
        .handle(&Handle::new("alice.test").unwrap())
        .pds_endpoint("https://pds.example")
        .build_genesis()
        .unwrap()
        .sign_genesis(&signer)
        .unwrap();
    let state = VerifiedPlcState::from_genesis(&genesis).unwrap();
    assert!(state.directory_assumption().timestamps().is_empty());
    for status in [200, 503] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let request =
            build_post_request(&endpoint, genesis.genesis_did().unwrap(), &genesis).unwrap();
        let path = format!("/{}", state.did().as_str());
        let peer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let mut received = Vec::new();
            let mut buf = [0; 1024];
            let end = loop {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buf[..n]);
                if let Some(i) = received.windows(4).position(|v| v == b"\r\n\r\n") {
                    break i + 4;
                }
            };
            let headers = String::from_utf8(received[..end].to_vec()).unwrap();
            assert!(headers.starts_with(&format!("POST {path} HTTP/1.1\r\n")));
            assert!(headers
                .to_ascii_lowercase()
                .contains("content-type: application/json"));
            let len = headers
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            while received.len() < end + len {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buf[..n]);
            }
            let body = received[end..].to_vec();
            let response = b"directory-private-body";
            write!(stream,"HTTP/1.1 {status} Result\r\nX-Receipt: private-header\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",response.len()).unwrap();
            stream.write_all(response).unwrap();
            body
        });
        let executor = HttpHostAdapter::new(
            &endpoint,
            "directory peer",
            HostConfiguration {
                request_body_limit: 8192u16.into(),
                response_body_limit: 8192u16.into(),
                cancellation: None,
                monotonic_clock: None,
            },
        );
        let mut directory = HttpPlcDirectoryTransport::new(executor);
        let observation = directory.submit(&request).unwrap();
        assert_eq!(peer.join().unwrap(), request.body());
        assert_eq!(
            necoherence::exact_json::parse_json_text(std::str::from_utf8(request.body()).unwrap())
                .unwrap(),
            *genesis.raw()
        );
        assert_eq!(observation.submitted_did(), genesis.genesis_did().unwrap());
        assert_eq!(observation.submitted_cid(), genesis.cid());
        assert_eq!(observation.status(), status);
        assert_eq!(observation.origin(), request.url());
        assert!(observation
            .observation()
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("x-receipt")));
        assert_eq!(observation.observation().body, b"directory-private-body");
        let safe = format!("{observation:?}");
        assert!(!safe.contains("directory-private-body"));
        assert!(!safe.contains("private-header"));
        let receipt = observation.into_receipt(&request);
        if status == 200 {
            assert_eq!(
                receipt.unwrap().observation().submitted_cid(),
                genesis.cid()
            );
        } else {
            let failure = receipt.unwrap_err();
            assert_eq!(failure.kind(), IdentityFailureKind::DirectoryRejected);
            assert!(failure.http_observation().is_some());
        }
    }
    let update = PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .build_update(&state)
        .unwrap()
        .sign_update(&signer, &state)
        .unwrap();
    let request = build_post_request("https://directory.example", state.did(), &update).unwrap();
    assert_eq!(request.did(), state.did());
    assert_eq!(request.cid(), update.cid());
    assert_eq!(
        necoherence::exact_json::parse_json_text(std::str::from_utf8(request.body()).unwrap())
            .unwrap(),
        *update.raw()
    );
    assert!(build_post_request(
        "https://directory.example/path",
        genesis.genesis_did().unwrap(),
        &genesis
    )
    .is_err());
}

#[test]
fn invalid_directory_failure_exposes_only_safe_origin() {
    use std::error::Error;
    let signer = Signer::new();
    let genesis = PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .build_genesis()
        .unwrap()
        .sign_genesis(&signer)
        .unwrap();
    for (directory, expected_origin) in [
        ("credential-canary", "directory-input"),
        (
            "https://user:credential-canary@directory.example",
            "https://directory.example",
        ),
        (
            "https://directory.example?token=credential-canary",
            "https://directory.example",
        ),
        ("mailto:credential-canary", "directory-input"),
    ] {
        let failure =
            build_post_request(directory, genesis.genesis_did().unwrap(), &genesis).unwrap_err();
        assert_eq!(failure.origin(), expected_origin);
        let public = format!(
            "{failure:?} {failure} {} {:?} {:?}",
            failure.origin(),
            failure.witness(),
            failure.source()
        );
        assert!(!public.contains("credential-canary"));
    }
    let request = build_post_request(
        "https://directory.example",
        genesis.genesis_did().unwrap(),
        &genesis,
    )
    .unwrap();
    assert!(request
        .url()
        .starts_with("https://directory.example/did:plc:"));
}

#[test]
fn http_directory_fetches_audit_evidence_for_state_verification() {
    let signer = Signer::new();
    let genesis = PlcOperationBuilder::new()
        .rotation_key(signer.did_key())
        .build_genesis()
        .unwrap()
        .sign_genesis(&signer)
        .unwrap();
    let did = genesis.genesis_did().unwrap().clone();
    let raw_op: serde_json::Value = serde_json::from_str(
        &necoherence::semantic_codegen_runtime::encode_json(genesis.raw()).unwrap(),
    )
    .unwrap();
    let audit = serde_json::json!([{
        "did":did.as_str(), "cid":genesis.cid().as_str(), "operation":raw_op,
        "createdAt":"2026-10-15T00:00:00Z", "nullified":false
    }])
    .to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let path = format!("/{}/log/audit", did.as_str());
    let peer = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let mut request = Vec::new();
        let mut buffer = [0; 1024];
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let count = stream.read(&mut buffer).unwrap();
            assert!(count > 0);
            request.extend_from_slice(&buffer[..count]);
        }
        assert!(String::from_utf8(request)
            .unwrap()
            .starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{audit}",
            audit.len()
        )
        .unwrap();
    });
    let executor = HttpHostAdapter::new(
        &endpoint,
        "audit directory",
        HostConfiguration {
            request_body_limit: 8192u16.into(),
            response_body_limit: 8192u16.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    );
    let mut transport = HttpPlcDirectoryTransport::new(executor);
    let evidence = transport.fetch_audit_log(&endpoint, &did).unwrap();
    let state = neco_atproto_identity::plc::AuditLog::decode(did, &evidence, &endpoint)
        .unwrap()
        .verify()
        .unwrap();
    assert_eq!(state.cid(), genesis.cid());
    peer.join().unwrap();
}
