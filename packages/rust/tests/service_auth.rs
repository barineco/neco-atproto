use neco_atproto::{
    parse_service_auth_jwt, verify_service_auth_jwt, verify_service_auth_with_resolver,
    ServiceAuthAlgorithm, ServiceAuthFailure, ServiceAuthPolicy,
};
use neco_atproto_core::{AtIdentifier, Did, Handle, Nsid};
use neco_atproto_identity::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};
use neco_atproto_identity::{
    decode_did_document, DidDocument, IdentityFailure, IdentityFailureKind, IdentityInfo,
    IdentityResolver, SourceKind,
};
use neco_sha2::Sha256;
use serde_json::{json, Value};
use std::error::Error;

const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

fn subtract_be_32(order: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0u16;
    for index in (0..32).rev() {
        let lhs = u16::from(order[index]);
        let rhs = u16::from(value[index]) + borrow;
        if lhs >= rhs {
            out[index] = (lhs - rhs) as u8;
            borrow = 0;
        } else {
            out[index] = (lhs + 256 - rhs) as u8;
            borrow = 1;
        }
    }
    out
}

fn into_high_s(signature: &[u8; 64], order: &[u8; 32]) -> [u8; 64] {
    let mut s = [0u8; 32];
    s.copy_from_slice(&signature[32..]);
    let flipped = subtract_be_32(order, &s);
    let mut high = *signature;
    high[32..].copy_from_slice(&flipped);
    high
}

enum TestSigner {
    Secp256k1(neco_secp::SecretKey),
    P256(neco_p256::SecretKey),
}

impl TestSigner {
    fn secp256k1(seed: u8) -> Self {
        Self::Secp256k1(neco_secp::SecretKey::from_bytes([seed; 32]).unwrap())
    }

    fn p256(seed: u8) -> Self {
        Self::P256(neco_p256::SecretKey::from_bytes([seed; 32]).unwrap())
    }

    fn parsed_key(&self) -> ParsedDidKey {
        match self {
            Self::Secp256k1(secret) => {
                let bytes = secret.public_key().unwrap().to_sec1_bytes();
                ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes).unwrap()
            }
            Self::P256(secret) => {
                let bytes = secret.public_key().unwrap().to_sec1_bytes();
                ParsedDidKey::new(KeyAlgorithm::P256, &bytes).unwrap()
            }
        }
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Secp256k1(_) => "ES256K",
            Self::P256(_) => "ES256",
        }
    }

    fn order(&self) -> &'static [u8; 32] {
        match self {
            Self::Secp256k1(_) => &SECP256K1_ORDER,
            Self::P256(_) => &P256_ORDER,
        }
    }

    fn sign_prehash(&self, digest: [u8; 32]) -> [u8; 64] {
        match self {
            Self::Secp256k1(secret) => secret.sign_ecdsa_prehash(digest).unwrap().to_bytes(),
            Self::P256(secret) => secret.sign_ecdsa_prehash(digest).unwrap().to_bytes(),
        }
    }

    fn sign_jwt(&self, header: &Value, claims: &Value) -> String {
        let encoded_header = neco_base64::encode_url(&serde_json::to_vec(header).unwrap());
        let encoded_claims = neco_base64::encode_url(&serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_claims}");
        let digest = Sha256::digest(signing_input.as_bytes()).unwrap();
        let signature = self.sign_prehash(digest);
        format!("{signing_input}.{}", neco_base64::encode_url(&signature))
    }

    fn sign_jwt_high_s(&self, header: &Value, claims: &Value) -> String {
        let encoded_header = neco_base64::encode_url(&serde_json::to_vec(header).unwrap());
        let encoded_claims = neco_base64::encode_url(&serde_json::to_vec(claims).unwrap());
        let signing_input = format!("{encoded_header}.{encoded_claims}");
        let digest = Sha256::digest(signing_input.as_bytes()).unwrap();
        let signature = into_high_s(&self.sign_prehash(digest), self.order());
        format!("{signing_input}.{}", neco_base64::encode_url(&signature))
    }
}

struct MockResolver {
    calls: usize,
    response: Result<DidDocument, IdentityFailure>,
}

impl MockResolver {
    fn with_doc(doc: DidDocument) -> Self {
        Self {
            calls: 0,
            response: Ok(doc),
        }
    }

    fn with_error(err: IdentityFailure) -> Self {
        Self {
            calls: 0,
            response: Err(err),
        }
    }
}

impl IdentityResolver for MockResolver {
    fn resolve_handle(&mut self, _handle: &Handle) -> Result<Did, IdentityFailure> {
        unreachable!("resolve_handle must not be called")
    }

    fn resolve_did(&mut self, _did: &Did) -> Result<DidDocument, IdentityFailure> {
        self.calls += 1;
        self.response.clone()
    }

    fn resolve_identity(
        &mut self,
        _identifier: &AtIdentifier,
    ) -> Result<IdentityInfo, IdentityFailure> {
        unreachable!("resolve_identity must not be called")
    }
}

fn build_did_doc(did: &Did, signing_key: Option<&ParsedDidKey>) -> DidDocument {
    let verification_methods = match signing_key {
        Some(key) => {
            let multibase = encode_did_key(key)
                .strip_prefix("did:key:")
                .unwrap()
                .to_owned();
            json!([{
                "id": format!("{}#atproto", did.as_str()),
                "type": "Multikey",
                "controller": did.as_str(),
                "publicKeyMultibase": multibase
            }])
        }
        None => json!([]),
    };
    let doc_json = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did.as_str(),
        "verificationMethod": verification_methods
    });
    let bytes = serde_json::to_vec(&doc_json).unwrap();
    decode_did_document(did, &bytes, "mock-resolver", SourceKind::Fixture).unwrap()
}

fn default_policy() -> ServiceAuthPolicy {
    ServiceAuthPolicy {
        expected_aud: Did::new("did:web:feedgen.example").unwrap(),
        expected_lxm: Some(Nsid::new("app.bsky.feed.getFeedSkeleton").unwrap()),
        now_seconds: 1_700_000_000,
        clock_skew_seconds: 30,
        max_lifetime_seconds: Some(300),
    }
}

fn base_claims() -> Value {
    json!({
        "iss": "did:plc:z72i7hdynmk6r22z27h6tvur",
        "aud": "did:web:feedgen.example",
        "exp": 1_700_000_120,
        "iat": 1_700_000_000,
        "lxm": "app.bsky.feed.getFeedSkeleton",
        "jti": "nonce-123"
    })
}

#[test]
fn es256k_and_es256_valid_tokens_verify_directly_and_with_resolver() {
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let policy = default_policy();

    for (signer, expected_alg) in [
        (TestSigner::secp256k1(11), ServiceAuthAlgorithm::Es256K),
        (TestSigner::p256(22), ServiceAuthAlgorithm::Es256),
    ] {
        let key = signer.parsed_key();
        let header_with_typ = json!({ "alg": signer.alg(), "typ": "JWT" });
        let header_without_typ = json!({ "alg": signer.alg() });
        let claims = base_claims();

        for header in [&header_with_typ, &header_without_typ] {
            let token = signer.sign_jwt(header, &claims);

            let unverified = parse_service_auth_jwt(&token).unwrap();
            assert_eq!(unverified.alg(), expected_alg);
            assert_eq!(unverified.claims().iss, iss);
            assert_eq!(unverified.claims().aud, policy.expected_aud);
            assert_eq!(unverified.claims().exp, 1_700_000_120);
            assert_eq!(unverified.claims().iat, Some(1_700_000_000));
            assert_eq!(unverified.claims().lxm, policy.expected_lxm);
            assert_eq!(unverified.claims().jti.as_deref(), Some("nonce-123"));
            assert_eq!(unverified.signature().len(), 64);
            assert!(token.starts_with(unverified.signing_input()));

            let verified = verify_service_auth_jwt(&token, &key, &policy).unwrap();
            assert_eq!(verified.alg(), expected_alg);
            assert_eq!(verified.claims(), unverified.claims());
            assert_eq!(verified.signing_key(), &key);

            let mut resolver = MockResolver::with_doc(build_did_doc(&iss, Some(&key)));
            let verified_via_resolver =
                verify_service_auth_with_resolver(&token, &mut resolver, &policy).unwrap();
            assert_eq!(resolver.calls, 1);
            assert_eq!(verified_via_resolver, verified);
        }
    }
}

#[test]
fn rejects_malformed_syntax_and_noncanonical_base64url() {
    let signer = TestSigner::secp256k1(3);
    let token = signer.sign_jwt(&json!({ "alg": "ES256K" }), &base_claims());
    let parts: Vec<&str> = token.split('.').collect();

    for malformed in [
        "",
        "only-one",
        "two.parts",
        "a.b.c.d",
        ".b.c",
        "a..c",
        "a.b.",
    ] {
        assert!(matches!(
            parse_service_auth_jwt(malformed).unwrap_err(),
            ServiceAuthFailure::MalformedToken { .. }
        ));
    }

    let padded_header = format!("{}=", parts[0]);
    let padded_token = format!("{padded_header}.{}.{}", parts[1], parts[2]);
    let err = parse_service_auth_jwt(&padded_token).unwrap_err();
    assert!(matches!(
        err,
        ServiceAuthFailure::InvalidEncoding {
            segment: "header",
            ..
        }
    ));
    assert!(err.source().is_some());

    let noncanonical_sig = format!(
        "{}.{}.{}B",
        parts[0],
        parts[1],
        &parts[2][..parts[2].len() - 1]
    );
    assert!(matches!(
        parse_service_auth_jwt(&noncanonical_sig).unwrap_err(),
        ServiceAuthFailure::InvalidEncoding {
            segment: "signature",
            ..
        }
    ));

    let short_sig = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        neco_base64::encode_url(&[0u8; 63])
    );
    assert!(matches!(
        parse_service_auth_jwt(&short_sig).unwrap_err(),
        ServiceAuthFailure::InvalidSignatureLength { actual: 63 }
    ));
}

#[test]
fn rejects_invalid_headers_including_alg_typ_crit_and_b64() {
    let signer = TestSigner::secp256k1(4);
    let claims = base_claims();

    for bad_alg in ["none", "HS256", "RS256", "ES384"] {
        let token = signer.sign_jwt(&json!({ "alg": bad_alg }), &claims);
        assert!(matches!(
            parse_service_auth_jwt(&token).unwrap_err(),
            ServiceAuthFailure::UnsupportedAlgorithm { .. }
        ));
    }

    for bad_header in [
        json!({}),
        json!({ "alg": 123 }),
        json!({ "alg": "ES256K", "typ": "dpop+jwt" }),
        json!({ "alg": "ES256K", "typ": null }),
        json!({ "alg": "ES256K", "typ": 42 }),
        json!(["not-an-object"]),
    ] {
        let token = signer.sign_jwt(&bad_header, &claims);
        assert!(matches!(
            parse_service_auth_jwt(&token).unwrap_err(),
            ServiceAuthFailure::InvalidHeader { .. }
        ));
    }

    let crit_token = signer.sign_jwt(&json!({ "alg": "ES256K", "crit": ["exp"] }), &claims);
    assert!(matches!(
        parse_service_auth_jwt(&crit_token).unwrap_err(),
        ServiceAuthFailure::UnsupportedHeaderParameter { parameter: "crit" }
    ));

    let b64_token = signer.sign_jwt(&json!({ "alg": "ES256K", "b64": false }), &claims);
    assert!(matches!(
        parse_service_auth_jwt(&b64_token).unwrap_err(),
        ServiceAuthFailure::UnsupportedHeaderParameter { parameter: "b64" }
    ));

    let bad_json_token = format!(
        "{}.{}.{}",
        neco_base64::encode_url(b"not-json"),
        neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap()),
        neco_base64::encode_url(&[0u8; 64])
    );
    let err = parse_service_auth_jwt(&bad_json_token).unwrap_err();
    assert!(matches!(err, ServiceAuthFailure::InvalidHeaderJson { .. }));
    assert!(err.source().is_some());
}

#[test]
fn rejects_invalid_claims_and_optional_claim_null_or_wrong_type() {
    let signer = TestSigner::secp256k1(5);
    let header = json!({ "alg": "ES256K" });

    let invalid_cases: Vec<(&str, Value)> = vec![
        ("claims", json!(["array"])),
        (
            "iss",
            json!({ "iss": "not-a-did", "aud": "did:web:feedgen.example", "exp": 1_700_000_120 }),
        ),
        (
            "aud",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "bad-aud", "exp": 1_700_000_120 }),
        ),
        (
            "exp",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120.5 }),
        ),
        (
            "exp",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": null }),
        ),
        (
            "iat",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "iat": null }),
        ),
        (
            "iat",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "iat": "1700000000" }),
        ),
        (
            "lxm",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": null }),
        ),
        (
            "lxm",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": 123 }),
        ),
        (
            "lxm",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": "invalid_nsid" }),
        ),
        (
            "jti",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": null }),
        ),
        (
            "jti",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": "" }),
        ),
        (
            "jti",
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": 999 }),
        ),
    ];

    for (expected_claim, claims) in invalid_cases {
        let token = signer.sign_jwt(&header, &claims);
        match parse_service_auth_jwt(&token).unwrap_err() {
            ServiceAuthFailure::InvalidClaim { claim, .. } => assert_eq!(claim, expected_claim),
            other => panic!("expected InvalidClaim({expected_claim}), got {other:?}"),
        }
    }
}

#[test]
fn rejects_policy_violations_including_lifetime_with_and_without_iat_and_i128_extremes() {
    let signer = TestSigner::secp256k1(6);
    let key = signer.parsed_key();
    let header = json!({ "alg": "ES256K" });
    let policy = default_policy();

    let mut wrong_aud = base_claims();
    wrong_aud["aud"] = json!("did:web:other.example");
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &wrong_aud), &key, &policy).unwrap_err(),
        ServiceAuthFailure::AudienceMismatch { .. }
    ));

    let mut wrong_lxm = base_claims();
    wrong_lxm["lxm"] = json!("app.bsky.feed.getAuthorFeed");
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &wrong_lxm), &key, &policy).unwrap_err(),
        ServiceAuthFailure::LexiconMethodMismatch {
            actual: Some(_),
            ..
        }
    ));

    let mut missing_lxm = base_claims();
    missing_lxm.as_object_mut().unwrap().remove("lxm");
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &missing_lxm), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::LexiconMethodMismatch { actual: None, .. }
    ));

    let mut expired = base_claims();
    expired["exp"] = json!(policy.now_seconds - policy.clock_skew_seconds as i64);
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &expired), &key, &policy).unwrap_err(),
        ServiceAuthFailure::TokenExpired { .. }
    ));

    let mut future_iat = base_claims();
    future_iat["iat"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64 + 1);
    future_iat["exp"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64 + 100);
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &future_iat), &key, &policy).unwrap_err(),
        ServiceAuthFailure::IssuedInFuture { .. }
    ));

    let mut exp_before_iat = base_claims();
    exp_before_iat["iat"] = json!(policy.now_seconds + 10);
    exp_before_iat["exp"] = json!(policy.now_seconds + 5);
    assert!(matches!(
        verify_service_auth_jwt(&signer.sign_jwt(&header, &exp_before_iat), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::InvalidTokenLifetime { iat: Some(_), .. }
    ));

    let mut excessive_with_iat = base_claims();
    excessive_with_iat["iat"] = json!(policy.now_seconds);
    excessive_with_iat["exp"] = json!(policy.now_seconds + 301);
    assert!(matches!(
        verify_service_auth_jwt(
            &signer.sign_jwt(&header, &excessive_with_iat),
            &key,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::InvalidTokenLifetime {
            iat: Some(_),
            max_lifetime_seconds: Some(300),
            ..
        }
    ));

    let mut excessive_without_iat = base_claims();
    excessive_without_iat.as_object_mut().unwrap().remove("iat");
    excessive_without_iat["exp"] = json!(policy.now_seconds + 30 + 301);
    assert!(matches!(
        verify_service_auth_jwt(
            &signer.sign_jwt(&header, &excessive_without_iat),
            &key,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::InvalidTokenLifetime {
            iat: None,
            max_lifetime_seconds: Some(300),
            ..
        }
    ));

    let mut boundary_without_iat = base_claims();
    boundary_without_iat.as_object_mut().unwrap().remove("iat");
    boundary_without_iat["exp"] = json!(policy.now_seconds + 30 + 300);
    assert!(verify_service_auth_jwt(
        &signer.sign_jwt(&header, &boundary_without_iat),
        &key,
        &policy
    )
    .is_ok());

    let extreme_policy = ServiceAuthPolicy {
        expected_aud: policy.expected_aud.clone(),
        expected_lxm: None,
        now_seconds: i64::MAX,
        clock_skew_seconds: u64::MAX,
        max_lifetime_seconds: Some(60),
    };
    let extreme_claims = json!({
        "iss": "did:plc:z72i7hdynmk6r22z27h6tvur",
        "aud": "did:web:feedgen.example",
        "exp": i64::MAX,
        "iat": i64::MIN
    });
    assert!(matches!(
        verify_service_auth_jwt(
            &signer.sign_jwt(&header, &extreme_claims),
            &key,
            &extreme_policy
        )
        .unwrap_err(),
        ServiceAuthFailure::InvalidTokenLifetime { .. }
    ));
}

#[test]
fn rejects_algorithm_mismatch_tampered_and_high_s_signatures_with_source() {
    let secp_signer = TestSigner::secp256k1(15);
    let p256_signer = TestSigner::p256(16);
    let secp_key = secp_signer.parsed_key();
    let p256_key = p256_signer.parsed_key();
    let policy = default_policy();
    let claims = base_claims();

    let secp_token = secp_signer.sign_jwt(&json!({ "alg": "ES256K" }), &claims);
    assert!(matches!(
        verify_service_auth_jwt(&secp_token, &p256_key, &policy).unwrap_err(),
        ServiceAuthFailure::AlgorithmKeyMismatch {
            alg: ServiceAuthAlgorithm::Es256K,
            key_algorithm: KeyAlgorithm::P256,
        }
    ));

    let p256_token = p256_signer.sign_jwt(&json!({ "alg": "ES256" }), &claims);
    assert!(matches!(
        verify_service_auth_jwt(&p256_token, &secp_key, &policy).unwrap_err(),
        ServiceAuthFailure::AlgorithmKeyMismatch {
            alg: ServiceAuthAlgorithm::Es256,
            key_algorithm: KeyAlgorithm::Secp256k1,
        }
    ));

    let parts: Vec<&str> = secp_token.split('.').collect();
    let mut sig_bytes = neco_base64::decode_url_strict(parts[2]).unwrap();
    sig_bytes[0] ^= 0xff;
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        neco_base64::encode_url(&sig_bytes)
    );
    let err = verify_service_auth_jwt(&tampered, &secp_key, &policy).unwrap_err();
    assert!(matches!(err, ServiceAuthFailure::InvalidSignature { .. }));
    let identity_err = err
        .source()
        .expect("source must exist")
        .downcast_ref::<IdentityFailure>()
        .expect("source must be IdentityFailure");
    assert_eq!(identity_err.kind(), IdentityFailureKind::Signature);

    for (signer, key) in [(secp_signer, secp_key), (p256_signer, p256_key)] {
        let high_s_token = signer.sign_jwt_high_s(&json!({ "alg": signer.alg() }), &claims);
        let err = verify_service_auth_jwt(&high_s_token, &key, &policy).unwrap_err();
        assert!(matches!(err, ServiceAuthFailure::InvalidSignature { .. }));
        let identity_err = err
            .source()
            .expect("source must exist")
            .downcast_ref::<IdentityFailure>()
            .expect("source must be IdentityFailure");
        assert_eq!(identity_err.kind(), IdentityFailureKind::Signature);
    }
}

#[test]
fn resolver_is_not_called_on_pre_resolution_policy_failures_and_validates_document() {
    let signer = TestSigner::secp256k1(21);
    let key = signer.parsed_key();
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let other_did = Did::new("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap();
    let header = json!({ "alg": "ES256K" });
    let policy = default_policy();

    let mut expired_claims = base_claims();
    expired_claims["exp"] = json!(policy.now_seconds - 100);
    let mut resolver = MockResolver::with_doc(build_did_doc(&iss, Some(&key)));
    assert!(matches!(
        verify_service_auth_with_resolver(
            &signer.sign_jwt(&header, &expired_claims),
            &mut resolver,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::TokenExpired { .. }
    ));
    assert_eq!(resolver.calls, 0);

    let mut wrong_aud_claims = base_claims();
    wrong_aud_claims["aud"] = json!("did:web:wrong.example");
    let mut resolver = MockResolver::with_doc(build_did_doc(&iss, Some(&key)));
    assert!(matches!(
        verify_service_auth_with_resolver(
            &signer.sign_jwt(&header, &wrong_aud_claims),
            &mut resolver,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::AudienceMismatch { .. }
    ));
    assert_eq!(resolver.calls, 0);

    let valid_token = signer.sign_jwt(&header, &base_claims());

    let mut mismatched_doc_resolver = MockResolver::with_doc(build_did_doc(&other_did, Some(&key)));
    assert!(matches!(
        verify_service_auth_with_resolver(&valid_token, &mut mismatched_doc_resolver, &policy)
            .unwrap_err(),
        ServiceAuthFailure::DocumentDidMismatch { .. }
    ));
    assert_eq!(mismatched_doc_resolver.calls, 1);

    let mut missing_key_resolver = MockResolver::with_doc(build_did_doc(&iss, None));
    assert!(matches!(
        verify_service_auth_with_resolver(&valid_token, &mut missing_key_resolver, &policy)
            .unwrap_err(),
        ServiceAuthFailure::MissingSigningKey { .. }
    ));
    assert_eq!(missing_key_resolver.calls, 1);

    let resolution_err = IdentityFailure::new(
        IdentityFailureKind::DidNotFound,
        "resolve_did",
        "mock-resolver",
        iss.as_str(),
        "DID not found",
    );
    let mut failing_resolver = MockResolver::with_error(resolution_err);
    let err = verify_service_auth_with_resolver(&valid_token, &mut failing_resolver, &policy)
        .unwrap_err();
    assert_eq!(failing_resolver.calls, 1);
    assert!(matches!(
        err,
        ServiceAuthFailure::DidResolutionFailed { .. }
    ));
    let identity_err = err
        .source()
        .expect("source must exist")
        .downcast_ref::<IdentityFailure>()
        .expect("source must be IdentityFailure");
    assert_eq!(identity_err.kind(), IdentityFailureKind::DidNotFound);
}
