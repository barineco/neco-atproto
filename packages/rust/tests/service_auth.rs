// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::{
    parse_service_auth_jwt, verify_service_auth_jwt, verify_service_auth_with_resolver, ClaimName,
    ClaimViolation, HeaderViolation, JsonFailure, LifetimeViolation, ServiceAuthAlgorithm,
    ServiceAuthFailure, ServiceAuthPolicy, UnsupportedHeaderParameter,
};
use neco_atproto_core::{AtIdentifier, Did, Handle, Nsid};
use neco_atproto_identity::did_key::{
    encode_did_key, DidKeyVerifyFailure, KeyAlgorithm, ParsedDidKey,
};
use neco_atproto_identity::test_support::TestSigner;
use neco_atproto_identity::{
    decode_did_document, DidDocument, IdentityFailure, IdentityFailureKind, IdentityInfo,
    IdentityResolver, SourceKind,
};
use serde_json::{json, Value};
use std::error::Error;

fn sign_jwt(signer: &TestSigner, header: &Value, claims: &Value) -> String {
    signer
        .sign_jwt(
            &serde_json::to_vec(header).unwrap(),
            &serde_json::to_vec(claims).unwrap(),
        )
        .unwrap()
}

fn sign_jwt_high_s(signer: &TestSigner, header: &Value, claims: &Value) -> String {
    signer
        .sign_jwt_high_s(
            &serde_json::to_vec(header).unwrap(),
            &serde_json::to_vec(claims).unwrap(),
        )
        .unwrap()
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

fn build_unparseable_did_doc(did: &Did) -> DidDocument {
    let doc_json = json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did.as_str(),
        "verificationMethod": [{
            "id": format!("{}#atproto", did.as_str()),
            "type": "Multikey",
            "controller": did.as_str(),
            "publicKeyMultibase": "zInvalidMultikey"
        }]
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

fn classify_exhaustive(failure: &ServiceAuthFailure) -> &'static str {
    match failure {
        ServiceAuthFailure::Segments { .. } => "segments",
        ServiceAuthFailure::EmptySegment { .. } => "empty",
        ServiceAuthFailure::Base64 { .. } => "base64",
        ServiceAuthFailure::Json { .. } => "json",
        ServiceAuthFailure::DuplicateMember { .. } => "duplicate",
        ServiceAuthFailure::InvalidSignatureLength { .. } => "sig_len",
        ServiceAuthFailure::Header(violation) => match violation {
            HeaderViolation::NotObject => "header_not_obj",
            HeaderViolation::AlgMissingOrNotString => "header_alg",
            HeaderViolation::UnsupportedParameter { parameter } => match parameter {
                UnsupportedHeaderParameter::Crit => "header_crit",
                UnsupportedHeaderParameter::B64 => "header_b64",
            },
            HeaderViolation::TypNotJwt => "header_typ",
        },
        ServiceAuthFailure::UnsupportedAlgorithm { .. } => "unsupported_alg",
        ServiceAuthFailure::Claim { violation, .. } => match violation {
            ClaimViolation::NotObject => "claim_not_obj",
            ClaimViolation::Missing => "claim_missing",
            ClaimViolation::NotInteger => "claim_not_int",
            ClaimViolation::NotString => "claim_not_str",
            ClaimViolation::EmptyString => "claim_empty",
            ClaimViolation::NullNotAllowed => "claim_null",
            ClaimViolation::InvalidDid { .. } => "claim_did",
            ClaimViolation::InvalidNsid { .. } => "claim_nsid",
        },
        ServiceAuthFailure::AudienceMismatch { .. } => "aud",
        ServiceAuthFailure::LexiconMethodMismatch { .. } => "lxm",
        ServiceAuthFailure::TokenExpired { .. } => "expired",
        ServiceAuthFailure::IssuedInFuture { .. } => "future",
        ServiceAuthFailure::Lifetime(violation) => match violation {
            LifetimeViolation::ExpBeforeIat { .. } => "exp_before_iat",
            LifetimeViolation::ExceedsMaxWithIat { .. } => "max_with_iat",
            LifetimeViolation::ExceedsMaxWithoutIat { .. } => "max_without_iat",
        },
        ServiceAuthFailure::AlgorithmKeyMismatch { .. } => "alg_key",
        ServiceAuthFailure::DigestBackend(_) => "digest",
        ServiceAuthFailure::Verification(_) => "verification",
        ServiceAuthFailure::DidResolutionFailed { .. } => "did_res",
        ServiceAuthFailure::DocumentDidMismatch { .. } => "doc_mismatch",
        ServiceAuthFailure::SigningKeyUnparseable { .. } => "unparseable",
        ServiceAuthFailure::MissingSigningKey { .. } => "missing_key",
    }
}

#[test]
fn accepts_es256k_and_es256() {
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let policy = default_policy();

    for (signer, expected_alg) in [
        (
            TestSigner::secp256k1(11).unwrap(),
            ServiceAuthAlgorithm::Es256K,
        ),
        (TestSigner::p256(22).unwrap(), ServiceAuthAlgorithm::Es256),
    ] {
        let key = signer.parsed_key().unwrap();
        let header_with_typ = json!({ "alg": signer.alg(), "typ": "JWT" });
        let header_without_typ = json!({ "alg": signer.alg() });
        let claims = base_claims();

        for header in [&header_with_typ, &header_without_typ] {
            let token = sign_jwt(&signer, header, &claims);

            let unverified = parse_service_auth_jwt(&token).unwrap();
            assert_eq!(unverified.alg(), expected_alg);
            assert_eq!(unverified.claims().iss, iss);
            assert_eq!(unverified.claims().aud, policy.expected_aud);
            assert_eq!(unverified.claims().exp, 1_700_000_120);
            assert_eq!(unverified.claims().iat, Some(1_700_000_000));
            assert_eq!(unverified.claims().lxm, policy.expected_lxm);
            assert_eq!(unverified.claims().jti.as_deref(), Some("nonce-123"));
            assert_eq!(unverified.signature().as_bytes().len(), 64);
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
    let signer = TestSigner::secp256k1(3).unwrap();
    let token = sign_jwt(&signer, &json!({ "alg": "ES256K" }), &base_claims());
    let parts: Vec<&str> = token.split('.').collect();

    for (malformed, expected_count) in [("", 1), ("only-one", 1), ("two.parts", 2), ("a.b.c.d", 4)]
    {
        let err = parse_service_auth_jwt(malformed).unwrap_err();
        assert_eq!(classify_exhaustive(&err), "segments");
        assert!(matches!(
            err,
            ServiceAuthFailure::Segments { count } if count == expected_count
        ));
    }

    for (malformed, expected_seg) in [
        (".b.c", "header"),
        ("a..c", "payload"),
        ("a.b.", "signature"),
    ] {
        let err = parse_service_auth_jwt(malformed).unwrap_err();
        assert!(matches!(
            err,
            ServiceAuthFailure::EmptySegment { segment } if segment == expected_seg
        ));
    }

    let padded_header = format!("{}=", parts[0]);
    let padded_token = format!("{padded_header}.{}.{}", parts[1], parts[2]);
    let err = parse_service_auth_jwt(&padded_token).unwrap_err();
    assert!(matches!(
        err,
        ServiceAuthFailure::Base64 {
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
        ServiceAuthFailure::Base64 {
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
fn rejects_invalid_headers_including_alg_typ_crit_b64_and_duplicate_keys() {
    let signer = TestSigner::secp256k1(4).unwrap();
    let claims = base_claims();

    for bad_alg in ["none", "HS256", "RS256", "ES384"] {
        let token = sign_jwt(&signer, &json!({ "alg": bad_alg }), &claims);
        assert!(matches!(
            parse_service_auth_jwt(&token).unwrap_err(),
            ServiceAuthFailure::UnsupportedAlgorithm { ref alg } if alg == bad_alg
        ));
    }

    for (bad_header, expected) in [
        (json!({}), HeaderViolation::AlgMissingOrNotString),
        (
            json!({ "alg": 123 }),
            HeaderViolation::AlgMissingOrNotString,
        ),
        (
            json!({ "alg": "ES256K", "typ": "dpop+jwt" }),
            HeaderViolation::TypNotJwt,
        ),
        (
            json!({ "alg": "ES256K", "typ": null }),
            HeaderViolation::TypNotJwt,
        ),
        (
            json!({ "alg": "ES256K", "typ": 42 }),
            HeaderViolation::TypNotJwt,
        ),
        (json!(["not-an-object"]), HeaderViolation::NotObject),
        (
            json!({ "alg": "ES256K", "crit": ["exp"] }),
            HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::Crit,
            },
        ),
        (
            json!({ "alg": "ES256K", "b64": false }),
            HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::B64,
            },
        ),
    ] {
        let token = sign_jwt(&signer, &bad_header, &claims);
        assert!(matches!(
            parse_service_auth_jwt(&token).unwrap_err(),
            ServiceAuthFailure::Header(violation) if violation == expected
        ));
    }

    let bad_json_token = format!(
        "{}.{}.{}",
        neco_base64::encode_url(b"not-json"),
        neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap()),
        neco_base64::encode_url(&[0u8; 64])
    );
    let err = parse_service_auth_jwt(&bad_json_token).unwrap_err();
    assert!(matches!(
        err,
        ServiceAuthFailure::Json {
            segment: "header",
            ..
        }
    ));
    assert!(err
        .source()
        .and_then(|src| src.downcast_ref::<JsonFailure>())
        .is_some());

    let dup_header_token = format!(
        "{}.{}.{}",
        neco_base64::encode_url(br#"{"alg":"ES256K","alg":"ES256"}"#),
        neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap()),
        neco_base64::encode_url(&[0u8; 64])
    );
    assert!(matches!(
        parse_service_auth_jwt(&dup_header_token).unwrap_err(),
        ServiceAuthFailure::DuplicateMember { segment: "header", ref name } if name == "alg"
    ));

    let dup_claims_token = format!(
        "{}.{}.{}",
        neco_base64::encode_url(br#"{"alg":"ES256K"}"#),
        neco_base64::encode_url(
            br#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1700000120,"iss":"did:plc:other"}"#
        ),
        neco_base64::encode_url(&[0u8; 64])
    );
    assert!(matches!(
        parse_service_auth_jwt(&dup_claims_token).unwrap_err(),
        ServiceAuthFailure::DuplicateMember { segment: "claims", ref name } if name == "iss"
    ));
}

#[test]
fn rejects_invalid_claims_and_optional_claim_null_or_wrong_type() {
    let signer = TestSigner::secp256k1(5).unwrap();
    let header = json!({ "alg": "ES256K" });

    type ClaimViolationCheck = fn(&ClaimViolation) -> bool;
    let invalid_cases: Vec<(ClaimName, ClaimViolationCheck, Value)> = vec![
        (
            ClaimName::Claims,
            |v| matches!(v, ClaimViolation::NotObject),
            json!(["array"]),
        ),
        (
            ClaimName::Iss,
            |v| matches!(v, ClaimViolation::InvalidDid { .. }),
            json!({ "iss": "not-a-did", "aud": "did:web:feedgen.example", "exp": 1_700_000_120 }),
        ),
        (
            ClaimName::Aud,
            |v| matches!(v, ClaimViolation::InvalidDid { .. }),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "bad-aud", "exp": 1_700_000_120 }),
        ),
        (
            ClaimName::Exp,
            |v| matches!(v, ClaimViolation::NotInteger),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120.5 }),
        ),
        (
            ClaimName::Exp,
            |v| matches!(v, ClaimViolation::NullNotAllowed),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": null }),
        ),
        (
            ClaimName::Iat,
            |v| matches!(v, ClaimViolation::NullNotAllowed),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "iat": null }),
        ),
        (
            ClaimName::Iat,
            |v| matches!(v, ClaimViolation::NotInteger),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "iat": "1700000000" }),
        ),
        (
            ClaimName::Lxm,
            |v| matches!(v, ClaimViolation::NullNotAllowed),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": null }),
        ),
        (
            ClaimName::Lxm,
            |v| matches!(v, ClaimViolation::NotString),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": 123 }),
        ),
        (
            ClaimName::Lxm,
            |v| matches!(v, ClaimViolation::InvalidNsid { .. }),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "lxm": "invalid_nsid" }),
        ),
        (
            ClaimName::Jti,
            |v| matches!(v, ClaimViolation::NullNotAllowed),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": null }),
        ),
        (
            ClaimName::Jti,
            |v| matches!(v, ClaimViolation::EmptyString),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": "" }),
        ),
        (
            ClaimName::Jti,
            |v| matches!(v, ClaimViolation::NotString),
            json!({ "iss": "did:plc:z72i7hdynmk6r22z27h6tvur", "aud": "did:web:feedgen.example", "exp": 1_700_000_120, "jti": 999 }),
        ),
    ];

    for (expected_claim, check_violation, claims) in invalid_cases {
        let token = sign_jwt(&signer, &header, &claims);
        match parse_service_auth_jwt(&token).unwrap_err() {
            ServiceAuthFailure::Claim { claim, violation } => {
                assert_eq!(claim, expected_claim);
                assert!(
                    check_violation(&violation),
                    "unexpected violation: {violation:?}"
                );
            }
            other => panic!("expected Claim({expected_claim:?}), got {other:?}"),
        }
    }
}

#[test]
fn rejects_policy_violations_and_checks_boundaries_and_none_branches() {
    let signer = TestSigner::secp256k1(6).unwrap();
    let key = signer.parsed_key().unwrap();
    let header = json!({ "alg": "ES256K" });
    let policy = default_policy();

    let mut wrong_aud = base_claims();
    wrong_aud["aud"] = json!("did:web:other.example");
    assert!(matches!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &wrong_aud), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::AudienceMismatch { .. }
    ));

    let mut wrong_lxm = base_claims();
    wrong_lxm["lxm"] = json!("app.bsky.feed.getAuthorFeed");
    assert!(matches!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &wrong_lxm), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::LexiconMethodMismatch {
            actual: Some(_),
            ..
        }
    ));

    let mut missing_lxm = base_claims();
    missing_lxm.as_object_mut().unwrap().remove("lxm");
    assert!(matches!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &missing_lxm), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::LexiconMethodMismatch { actual: None, .. }
    ));

    let mut exp_boundary_fail = base_claims();
    exp_boundary_fail["exp"] = json!(policy.now_seconds - policy.clock_skew_seconds as i64);
    assert!(matches!(
        verify_service_auth_jwt(
            &sign_jwt(&signer, &header, &exp_boundary_fail),
            &key,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::TokenExpired { .. }
    ));

    let mut exp_boundary_ok = base_claims();
    exp_boundary_ok["exp"] = json!(policy.now_seconds - policy.clock_skew_seconds as i64 + 1);
    exp_boundary_ok["iat"] = json!(policy.now_seconds - 50);
    assert!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &exp_boundary_ok), &key, &policy)
            .is_ok()
    );

    let mut iat_boundary_ok = base_claims();
    iat_boundary_ok["iat"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64);
    iat_boundary_ok["exp"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64 + 10);
    assert!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &iat_boundary_ok), &key, &policy)
            .is_ok()
    );

    let mut future_iat = base_claims();
    future_iat["iat"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64 + 1);
    future_iat["exp"] = json!(policy.now_seconds + policy.clock_skew_seconds as i64 + 100);
    assert!(matches!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &future_iat), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::IssuedInFuture { .. }
    ));

    let mut exp_before_iat = base_claims();
    exp_before_iat["iat"] = json!(policy.now_seconds + 10);
    exp_before_iat["exp"] = json!(policy.now_seconds + 5);
    assert!(matches!(
        verify_service_auth_jwt(&sign_jwt(&signer, &header, &exp_before_iat), &key, &policy)
            .unwrap_err(),
        ServiceAuthFailure::Lifetime(LifetimeViolation::ExpBeforeIat { .. })
    ));

    let mut boundary_with_iat = base_claims();
    boundary_with_iat["iat"] = json!(policy.now_seconds);
    boundary_with_iat["exp"] = json!(policy.now_seconds + 300);
    assert!(verify_service_auth_jwt(
        &sign_jwt(&signer, &header, &boundary_with_iat),
        &key,
        &policy
    )
    .is_ok());

    let mut excessive_with_iat = base_claims();
    excessive_with_iat["iat"] = json!(policy.now_seconds);
    excessive_with_iat["exp"] = json!(policy.now_seconds + 301);
    assert!(matches!(
        verify_service_auth_jwt(
            &sign_jwt(&signer, &header, &excessive_with_iat),
            &key,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithIat {
            max_lifetime_seconds: 300,
            ..
        })
    ));

    let mut excessive_without_iat = base_claims();
    excessive_without_iat.as_object_mut().unwrap().remove("iat");
    excessive_without_iat["exp"] = json!(policy.now_seconds + 30 + 301);
    assert!(matches!(
        verify_service_auth_jwt(
            &sign_jwt(&signer, &header, &excessive_without_iat),
            &key,
            &policy
        )
        .unwrap_err(),
        ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithoutIat {
            max_lifetime_seconds: 300,
            ..
        })
    ));

    let mut boundary_without_iat = base_claims();
    boundary_without_iat.as_object_mut().unwrap().remove("iat");
    boundary_without_iat["exp"] = json!(policy.now_seconds + 30 + 300);
    assert!(verify_service_auth_jwt(
        &sign_jwt(&signer, &header, &boundary_without_iat),
        &key,
        &policy
    )
    .is_ok());

    let none_branches_policy = ServiceAuthPolicy {
        expected_aud: policy.expected_aud.clone(),
        expected_lxm: None,
        now_seconds: policy.now_seconds,
        clock_skew_seconds: 30,
        max_lifetime_seconds: None,
    };
    let mut no_lxm_large_exp = base_claims();
    no_lxm_large_exp.as_object_mut().unwrap().remove("lxm");
    no_lxm_large_exp["exp"] = json!(policy.now_seconds + 1_000_000);
    assert!(verify_service_auth_jwt(
        &sign_jwt(&signer, &header, &no_lxm_large_exp),
        &key,
        &none_branches_policy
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
            &sign_jwt(&signer, &header, &extreme_claims),
            &key,
            &extreme_policy
        )
        .unwrap_err(),
        ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithIat { .. })
    ));
}

#[test]
fn rejects_algorithm_mismatch_and_tampered_inputs_and_accepts_high_s_jwt() {
    let secp_signer = TestSigner::secp256k1(15).unwrap();
    let p256_signer = TestSigner::p256(16).unwrap();
    let secp_key = secp_signer.parsed_key().unwrap();
    let p256_key = p256_signer.parsed_key().unwrap();
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let policy = default_policy();
    let claims = base_claims();

    let secp_token = sign_jwt(&secp_signer, &json!({ "alg": "ES256K" }), &claims);
    assert!(matches!(
        verify_service_auth_jwt(&secp_token, &p256_key, &policy).unwrap_err(),
        ServiceAuthFailure::AlgorithmKeyMismatch {
            alg: ServiceAuthAlgorithm::Es256K,
            key_algorithm: KeyAlgorithm::P256,
        }
    ));

    let p256_token = sign_jwt(&p256_signer, &json!({ "alg": "ES256" }), &claims);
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
    let tampered_sig = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        neco_base64::encode_url(&sig_bytes)
    );
    let err = verify_service_auth_jwt(&tampered_sig, &secp_key, &policy).unwrap_err();
    assert!(matches!(
        err,
        ServiceAuthFailure::Verification(DidKeyVerifyFailure::SignatureMismatch {
            algorithm: KeyAlgorithm::Secp256k1
        })
    ));
    assert!(err
        .source()
        .and_then(|source| source.downcast_ref::<DidKeyVerifyFailure>())
        .is_some());

    let tampered_header = format!(
        "{}.{}.{}",
        neco_base64::encode_url(br#"{"alg":"ES256K","typ":"JWT"}"#),
        parts[1],
        parts[2]
    );
    assert!(matches!(
        verify_service_auth_jwt(&tampered_header, &secp_key, &policy).unwrap_err(),
        ServiceAuthFailure::Verification(DidKeyVerifyFailure::SignatureMismatch { .. })
    ));

    let mut alt_claims = claims.clone();
    alt_claims["jti"] = json!("tampered-nonce");
    let tampered_payload = format!(
        "{}.{}.{}",
        parts[0],
        neco_base64::encode_url(&serde_json::to_vec(&alt_claims).unwrap()),
        parts[2]
    );
    assert!(matches!(
        verify_service_auth_jwt(&tampered_payload, &secp_key, &policy).unwrap_err(),
        ServiceAuthFailure::Verification(DidKeyVerifyFailure::SignatureMismatch { .. })
    ));

    for (signer, key) in [(secp_signer, secp_key), (p256_signer, p256_key)] {
        let high_s_token = sign_jwt_high_s(&signer, &json!({ "alg": signer.alg() }), &claims);
        assert!(verify_service_auth_jwt(&high_s_token, &key, &policy).is_ok());

        let mut resolver = MockResolver::with_doc(build_did_doc(&iss, Some(&key)));
        assert!(verify_service_auth_with_resolver(&high_s_token, &mut resolver, &policy).is_ok());
        assert_eq!(resolver.calls, 1);
    }
}

#[test]
fn resolver_is_called_zero_times_for_five_policy_rejections() {
    let signer = TestSigner::secp256k1(21).unwrap();
    let key = signer.parsed_key().unwrap();
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let header = json!({ "alg": "ES256K" });
    let policy = default_policy();

    let mut expired = base_claims();
    expired["exp"] = json!(policy.now_seconds - 100);

    let mut wrong_aud = base_claims();
    wrong_aud["aud"] = json!("did:web:wrong.example");

    let mut wrong_lxm = base_claims();
    wrong_lxm["lxm"] = json!("app.bsky.feed.getAuthorFeed");

    let mut future_iat = base_claims();
    future_iat["iat"] = json!(policy.now_seconds + 100);
    future_iat["exp"] = json!(policy.now_seconds + 200);

    let mut excessive_lifetime = base_claims();
    excessive_lifetime["iat"] = json!(policy.now_seconds);
    excessive_lifetime["exp"] = json!(policy.now_seconds + 500);

    for bad_claims in [
        expired,
        wrong_aud,
        wrong_lxm,
        future_iat,
        excessive_lifetime,
    ] {
        let mut resolver = MockResolver::with_doc(build_did_doc(&iss, Some(&key)));
        let err = verify_service_auth_with_resolver(
            &sign_jwt(&signer, &header, &bad_claims),
            &mut resolver,
            &policy,
        )
        .unwrap_err();
        assert_eq!(resolver.calls, 0);
        let _ = classify_exhaustive(&err);
    }
}

#[test]
fn resolver_validates_document_and_distinguishes_signing_key_failures() {
    let signer = TestSigner::secp256k1(21).unwrap();
    let key = signer.parsed_key().unwrap();
    let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
    let other_did = Did::new("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap();
    let header = json!({ "alg": "ES256K" });
    let policy = default_policy();

    let valid_token = sign_jwt(&signer, &header, &base_claims());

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

    let mut unparseable_key_resolver = MockResolver::with_doc(build_unparseable_did_doc(&iss));
    let unparseable_err =
        verify_service_auth_with_resolver(&valid_token, &mut unparseable_key_resolver, &policy)
            .unwrap_err();
    assert_eq!(unparseable_key_resolver.calls, 1);
    assert!(matches!(
        unparseable_err,
        ServiceAuthFailure::SigningKeyUnparseable { .. }
    ));
    assert!(unparseable_err
        .source()
        .and_then(|source| source.downcast_ref::<IdentityFailure>())
        .is_some());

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
