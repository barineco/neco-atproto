use neco_atproto_core::{AtIdentifier, Did, Handle};
use neco_atproto_identity::fixture::FixtureIdentityTransport;
use neco_atproto_identity::*;
use serde_json::json;
use std::collections::BTreeMap;

const DID: &str = "did:plc:abcdefghijklmnopqrstuvwx";
const KEY: &str = "zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ";

fn doc(claims: Vec<&str>) -> serde_json::Value {
    json!({"id": DID, "alsoKnownAs":claims,
        "unknown": {"number":123456789012345678901234567890u128,"unicode":"日本語"},
        "service":[{"id":"#other","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://wrong.example"},
            {"id":format!("{DID}#atproto_pds"),"type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example"}],
        "verificationMethod":[{"id":"#atproto","type":"Multikey","controller":"did:web:other.example","publicKeyMultibase":KEY},
            {"id":format!("{DID}#atproto"),"type":"Multikey","controller":DID,"publicKeyMultibase":KEY}]
    })
}

fn fixture(
    document: serde_json::Value,
    handles: &[(&str, &str)],
    source: SourceKind,
) -> FixtureIdentityTransport {
    let handles = handles
        .iter()
        .map(|(h, d)| {
            (
                h.to_string(),
                Ok(ResolutionObservation::new(
                    "resolve_handle",
                    "supplied leaf",
                    serde_json::to_vec(&json!({"did":d})).unwrap(),
                    source,
                )),
            )
        })
        .collect();
    let dids = BTreeMap::from([(
        DID.to_owned(),
        Ok(ResolutionObservation::new(
            "resolve_did",
            "supplied leaf",
            serde_json::to_vec(&document).unwrap(),
            source,
        )),
    )]);
    FixtureIdentityTransport::new(handles, dids)
}

#[test]
fn document_owns_complete_json_and_validated_first_projections() {
    let expected = Did::new(DID).unwrap();
    let value = doc(vec!["bad", "at://ALICE.Test", "at://bob.test"]);
    let mut bytes = serde_json::to_vec(&value).unwrap();
    let document =
        decode_did_document(&expected, &bytes, "supplied document", SourceKind::Fixture).unwrap();
    let exact_value =
        necoherence::exact_json::parse_json_text(&serde_json::to_string(&value).unwrap()).unwrap();
    assert_eq!(document.raw(), &exact_value);
    assert_eq!(document.claimed_handle().unwrap().as_str(), "alice.test");
    assert_eq!(
        document.pds_endpoint().unwrap(),
        Some("https://pds.example")
    );
    assert!(document.signing_key().unwrap().is_some());
    let escaped = format!("{{\"id\":\"{DID}\",\"n\":123456789012345678901234567890.1234567890123456789,\"s\":\"\\u65e5\\u672c\\ud83d\\ude00\"}}");
    let escaped_doc =
        decode_did_document(&expected, escaped.as_bytes(), "escape", SourceKind::Fixture).unwrap();
    let necoherence::exact_json::JsonValue::Obj(ref escaped_members) = *escaped_doc.raw() else {
        panic!("expected object");
    };
    assert_eq!(
        escaped_members
            .iter()
            .find(|(k, _)| k == "s")
            .map(|(_, v)| v),
        Some(&necoherence::exact_json::JsonValue::Str(
            "日本😀".to_owned()
        ))
    );
    let n_val = &escaped_members.iter().find(|(k, _)| k == "n").unwrap().1;
    assert_eq!(
        necoherence::semantic_codegen_runtime::encode_json(n_val).unwrap(),
        "123456789012345678901234567890.1234567890123456789"
    );
    bytes = serde_json::to_vec(&json!({"id":"did:web:other.example"})).unwrap();
    assert_eq!(
        decode_did_document(&expected, &bytes, "mismatch", SourceKind::Fixture)
            .unwrap_err()
            .locator(),
        "id"
    );
    let control = format!("{{\"id\":\"{DID}\",\"s\":\"a\nb\"}}");
    assert!(decode_did_document(
        &expected,
        control.as_bytes(),
        "control",
        SourceKind::Fixture
    )
    .is_err());
}

#[test]
fn first_id_type_pds_selection_preserves_endpoint_failure() {
    for endpoint in [
        "https://pds.example/path",
        "https://user@pds.example",
        "https://pds.example?x=1",
        "not a URL",
    ] {
        let mut value = doc(vec![]);
        value["service"] = json!([
            {"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":endpoint},
            {"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://valid.example"}]);
        let document = decode_did_document(
            &Did::new(DID).unwrap(),
            &serde_json::to_vec(&value).unwrap(),
            "PDS",
            SourceKind::Fixture,
        )
        .unwrap();
        let failure = document.pds_endpoint().unwrap_err();
        assert_eq!(failure.kind(), IdentityFailureKind::Projection);
        assert_eq!(failure.locator(), "service[0].serviceEndpoint");
    }
}

#[test]
fn handle_input_requires_requested_handle_and_first_claim_backlink() {
    let document = doc(vec!["at://first.test", "at://alice.test"]);
    let mut resolver = ResolvingIdentity::new(
        fixture(
            document,
            &[("alice.test", DID), ("first.test", "did:web:wrong.test")],
            SourceKind::Fixture,
        ),
        ResolutionEnvironment::Development,
    );
    let failure = resolver
        .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
        .unwrap_err();
    assert_eq!(failure.kind(), IdentityFailureKind::HandleNotVerified);
    assert_eq!(
        failure.cause().unwrap().condition(),
        "backlink DID differs from document DID"
    );
    let identity = resolver
        .resolve_identity(&AtIdentifier::new(DID).unwrap())
        .unwrap();
    assert_eq!(identity.did().as_str(), DID);
    assert!(
        matches!(identity.handle_status(), HandleStatus::Invalid { claimed:Some(h),.. } if h.as_str()=="first.test")
    );
    let mut resolver = ResolvingIdentity::new(
        fixture(
            doc(vec!["at://bob.test"]),
            &[("alice.test", DID), ("bob.test", DID)],
            SourceKind::Fixture,
        ),
        ResolutionEnvironment::Development,
    );
    assert_eq!(
        resolver
            .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
            .unwrap_err()
            .kind(),
        IdentityFailureKind::HandleNotVerified
    );
}

#[test]
fn did_identity_keeps_missing_and_failed_handle_status() {
    for claims in [vec![], vec!["at://missing.test"]] {
        let mut resolver = ResolvingIdentity::new(
            fixture(doc(claims), &[], SourceKind::Fixture),
            ResolutionEnvironment::Development,
        );
        let identity = resolver
            .resolve_identity(&AtIdentifier::new(DID).unwrap())
            .unwrap();
        assert_eq!(identity.did().as_str(), DID);
        assert!(matches!(
            identity.handle_status(),
            HandleStatus::Invalid { .. }
        ));
    }
    let mut resolver = ResolvingIdentity::new(
        fixture(
            doc(vec!["at://alice.test"]),
            &[("alice.test", DID)],
            SourceKind::Fixture,
        ),
        ResolutionEnvironment::Development,
    );
    let identity = resolver
        .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
        .unwrap();
    assert!(
        matches!(identity.handle_status(),HandleStatus::Verified(h) if h.as_str()=="alice.test")
    );
}

#[test]
fn supplied_source_observations_share_composition() {
    let mut values = Vec::new();
    for source in [SourceKind::Fixture, SourceKind::Network] {
        let mut resolver = ResolvingIdentity::new(
            fixture(doc(vec!["at://alice.test"]), &[("alice.test", DID)], source),
            ResolutionEnvironment::Development,
        );
        let value = resolver
            .resolve_identity(&AtIdentifier::new(DID).unwrap())
            .unwrap();
        assert_eq!(value.document().source_kind(), source);
        values.push(value);
    }
    assert_eq!(values[0].did(), values[1].did());
    assert!(matches!(
        (values[0].handle_status(), values[1].handle_status()),
        (HandleStatus::Verified(lhs), HandleStatus::Verified(rhs)) if lhs == rhs
    ));
    assert_eq!(values[0].document().raw(), values[1].document().raw());
}

#[test]
fn account_method_and_environment_policy_precede_leaf_effect() {
    use neco_atproto_identity::resolver::validate_account_did;
    for did in [DID, "did:web:example.com", "did:web:%65xample.com"] {
        validate_account_did(&Did::new(did).unwrap(), ResolutionEnvironment::Public).unwrap();
    }
    for did in ["did:key:z123", "did:example:value"] {
        assert_eq!(
            validate_account_did(&Did::new(did).unwrap(), ResolutionEnvironment::Public)
                .unwrap_err()
                .kind(),
            IdentityFailureKind::UnsupportedMethod
        );
    }
    assert_eq!(
        validate_account_did(
            &Did::new("did:web:example.com:path").unwrap(),
            ResolutionEnvironment::Public
        )
        .unwrap_err()
        .kind(),
        IdentityFailureKind::UnsupportedMethod,
    );
    for did in ["did:web:EXAMPLE.com", "did:web:example.com%2F.."] {
        assert_eq!(
            validate_account_did(&Did::new(did).unwrap(), ResolutionEnvironment::Public)
                .unwrap_err()
                .kind(),
            IdentityFailureKind::ResolutionFailure
        );
    }
    for did in ["did:web:localhost%3A1234", "did:web:alice.test"] {
        assert!(
            validate_account_did(&Did::new(did).unwrap(), ResolutionEnvironment::Public).is_err()
        );
        validate_account_did(&Did::new(did).unwrap(), ResolutionEnvironment::Development).unwrap();
    }
    assert!(validate_account_did(
        &Did::new("did:web:alice.test%zz").unwrap(),
        ResolutionEnvironment::Development
    )
    .is_err());
    let mut resolver = ResolvingIdentity::new(
        FixtureIdentityTransport::new(BTreeMap::new(), BTreeMap::new()),
        ResolutionEnvironment::Public,
    );
    assert_eq!(
        resolver
            .resolve_handle(&Handle::new("handle.invalid").unwrap())
            .unwrap_err()
            .kind(),
        IdentityFailureKind::ResolutionFailure
    );
    let failure = resolver.resolve_did(&Did::new(DID).unwrap()).unwrap_err();
    assert_eq!(failure.kind(), IdentityFailureKind::DidNotFound);
    assert_eq!(failure.origin(), "supplied fixture");
}

#[test]
fn hosted_transport_and_fixture_use_the_same_identity_pipeline() {
    use neco_atproto_xrpc::HttpHostAdapter;
    use necoherence::network_effect::HostConfiguration;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let document = doc(vec!["at://alice.test"]);
    let expected_document = document.clone();
    let peer = std::thread::spawn(move || {
        let mut paths = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(60)))
                .unwrap();
            let mut bytes = Vec::new();
            let mut buf = [0; 1024];
            while !bytes.windows(4).any(|v| v == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0);
                bytes.extend_from_slice(&buf[..n]);
            }
            let request = String::from_utf8(bytes).unwrap();
            let path = request
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .to_owned();
            let body = if path.starts_with("/xrpc/com.atproto.identity.resolveHandle?") {
                serde_json::to_vec(&json!({"did":DID})).unwrap()
            } else {
                assert_eq!(path, format!("/{}", DID.replace(':', "%3A")));
                serde_json::to_vec(&document).unwrap()
            };
            paths.push(path);
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            stream.write_all(&body).unwrap();
        }
        paths
    });
    fn executor(endpoint: &str) -> HttpHostAdapter {
        HttpHostAdapter::new(
            endpoint,
            "identity peer",
            HostConfiguration {
                request_body_limit: IDENTITY_HTTP_BODY_LIMITS.0.into(),
                response_body_limit: IDENTITY_HTTP_BODY_LIMITS.1.into(),
                cancellation: None,
                monotonic_clock: None,
            },
        )
    }
    let mut network = ResolvingIdentity::new(
        StandardIdentityTransport::new(executor(&endpoint), executor(&endpoint), executor),
        ResolutionEnvironment::Development,
    );
    let observed = network
        .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
        .unwrap();
    let mut supplied = ResolvingIdentity::new(
        fixture(
            expected_document,
            &[("alice.test", DID)],
            SourceKind::Fixture,
        ),
        ResolutionEnvironment::Development,
    );
    let expected = supplied
        .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
        .unwrap();
    assert_eq!(observed.did(), expected.did());
    assert!(matches!(
        (observed.handle_status(), expected.handle_status()),
        (HandleStatus::Verified(lhs), HandleStatus::Verified(rhs)) if lhs == rhs
    ));
    assert_eq!(observed.document().raw(), expected.document().raw());
    assert_eq!(observed.document().source_kind(), SourceKind::Network);
    assert_eq!(expected.document().source_kind(), SourceKind::Fixture);
    let paths = peer.join().unwrap();
    assert_eq!(
        paths[0],
        "/xrpc/com.atproto.identity.resolveHandle?handle=alice.test"
    );
    assert_eq!(paths[1], format!("/{}", DID.replace(':', "%3A")));
    assert_eq!(paths[2], paths[0]);
}

#[test]
fn handle_input_failure_keeps_the_leaf_not_found_cause() {
    let mut resolver = ResolvingIdentity::new(
        FixtureIdentityTransport::new(BTreeMap::new(), BTreeMap::new()),
        ResolutionEnvironment::Development,
    );
    let failure = resolver
        .resolve_identity(&AtIdentifier::new("missing.test").unwrap())
        .unwrap_err();
    assert_eq!(failure.kind(), IdentityFailureKind::HandleNotVerified);
    assert_eq!(
        failure.cause().unwrap().kind(),
        IdentityFailureKind::HandleNotFound
    );
    assert_eq!(failure.cause().unwrap().origin(), "supplied fixture");
    let handles = BTreeMap::from([(
        "alice.test".to_owned(),
        Ok(ResolutionObservation::new(
            "resolve_handle",
            "supplied leaf",
            serde_json::to_vec(&json!({"did":DID})).unwrap(),
            SourceKind::Fixture,
        )),
    )]);
    let mut resolver = ResolvingIdentity::new(
        FixtureIdentityTransport::new(handles, BTreeMap::new()),
        ResolutionEnvironment::Development,
    );
    let failure = resolver
        .resolve_identity(&AtIdentifier::new("alice.test").unwrap())
        .unwrap_err();
    assert_eq!(failure.kind(), IdentityFailureKind::HandleNotVerified);
    assert_eq!(
        failure.cause().unwrap().kind(),
        IdentityFailureKind::DidNotFound
    );
}
