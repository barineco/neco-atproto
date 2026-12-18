// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::syntax::ServiceAuthAlgorithm;
use crate::json_failure::JsonFailure;
use neco_atproto_core::{Did, DidError, Nsid, NsidError};
use neco_atproto_identity::did_key::{DidKeyVerifyFailure, KeyAlgorithm};
use neco_atproto_identity::IdentityFailure;
use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedHeaderParameter {
    Crit,
    B64,
}

impl fmt::Display for UnsupportedHeaderParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Crit => "crit",
            Self::B64 => "b64",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderViolation {
    NotObject,
    AlgMissingOrNotString,
    UnsupportedParameter {
        parameter: UnsupportedHeaderParameter,
    },
    TypNotJwt,
}

impl fmt::Display for HeaderViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotObject => f.write_str("header must be a JSON object"),
            Self::AlgMissingOrNotString => f.write_str("alg must be a string"),
            Self::UnsupportedParameter { parameter } => {
                write!(f, "unsupported parameter `{parameter}`")
            }
            Self::TypNotJwt => f.write_str("typ must be the string `JWT`"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimName {
    Claims,
    Iss,
    Aud,
    Exp,
    Iat,
    Lxm,
    Jti,
}

impl ClaimName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claims => "claims",
            Self::Iss => "iss",
            Self::Aud => "aud",
            Self::Exp => "exp",
            Self::Iat => "iat",
            Self::Lxm => "lxm",
            Self::Jti => "jti",
        }
    }
}

impl fmt::Display for ClaimName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimViolation {
    NotObject,
    Missing,
    NotInteger,
    NotString,
    EmptyString,
    NullNotAllowed,
    InvalidDid { source: DidError },
    InvalidNsid { source: NsidError },
}

impl fmt::Display for ClaimViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotObject => f.write_str("payload must be a JSON object"),
            Self::Missing => f.write_str("missing required claim"),
            Self::NotInteger => f.write_str("must be an integer UNIX timestamp"),
            Self::NotString => f.write_str("must be a string"),
            Self::EmptyString => f.write_str("must not be empty"),
            Self::NullNotAllowed => f.write_str("must not be null"),
            Self::InvalidDid { source } => write!(f, "invalid DID: {source}"),
            Self::InvalidNsid { source } => write!(f, "invalid NSID: {source}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifetimeViolation {
    ExpBeforeIat {
        exp: i64,
        iat: i64,
    },
    ExceedsMaxWithIat {
        exp: i64,
        iat: i64,
        max_lifetime_seconds: u64,
    },
    ExceedsMaxWithoutIat {
        exp: i64,
        now_seconds: i64,
        clock_skew_seconds: u64,
        max_lifetime_seconds: u64,
    },
}

impl fmt::Display for LifetimeViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpBeforeIat { exp, iat } => {
                write!(f, "exp ({exp}) precedes iat ({iat})")
            }
            Self::ExceedsMaxWithIat {
                exp,
                iat,
                max_lifetime_seconds,
            } => write!(
                f,
                "lifetime (exp={exp}, iat={iat}) exceeds max_lifetime_seconds={max_lifetime_seconds}"
            ),
            Self::ExceedsMaxWithoutIat {
                exp,
                now_seconds,
                clock_skew_seconds,
                max_lifetime_seconds,
            } => write!(
                f,
                "exp ({exp}) exceeds now ({now_seconds}) + skew ({clock_skew_seconds}) + max_lifetime_seconds ({max_lifetime_seconds})"
            ),
        }
    }
}

#[derive(Debug)]
pub enum ServiceAuthFailure {
    Segments {
        count: usize,
    },
    EmptySegment {
        segment: &'static str,
    },
    Base64 {
        segment: &'static str,
        failure: neco_base64::Base64Error,
    },
    Json {
        segment: &'static str,
        failure: JsonFailure,
    },
    DuplicateMember {
        segment: &'static str,
        name: String,
    },
    InvalidSignatureLength {
        actual: usize,
    },
    Header(HeaderViolation),
    UnsupportedAlgorithm {
        alg: String,
    },
    Claim {
        claim: ClaimName,
        violation: ClaimViolation,
    },
    AudienceMismatch {
        expected: Did,
        actual: Did,
    },
    LexiconMethodMismatch {
        expected: Nsid,
        actual: Option<Nsid>,
    },
    TokenExpired {
        exp: i64,
        now_seconds: i64,
        clock_skew_seconds: u64,
    },
    IssuedInFuture {
        iat: i64,
        now_seconds: i64,
        clock_skew_seconds: u64,
    },
    Lifetime(LifetimeViolation),
    AlgorithmKeyMismatch {
        alg: ServiceAuthAlgorithm,
        key_algorithm: KeyAlgorithm,
    },
    DigestBackend(neco_sha2::Sha256Error),
    Verification(DidKeyVerifyFailure),
    DidResolutionFailed {
        iss: Did,
        source: IdentityFailure,
    },
    DocumentDidMismatch {
        expected: Did,
        actual: Did,
    },
    SigningKeyUnparseable {
        iss: Did,
        source: IdentityFailure,
    },
    MissingSigningKey {
        iss: Did,
    },
}

impl fmt::Display for ServiceAuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Segments { count } => {
                write!(f, "expected 3 dot-separated JWT segments, got {count}")
            }
            Self::EmptySegment { segment } => {
                write!(f, "JWT {segment} segment must not be empty")
            }
            Self::Base64 { segment, failure } => {
                write!(f, "invalid base64url encoding in JWT {segment}: {failure}")
            }
            Self::Json { segment, failure } => {
                write!(f, "invalid service auth JWT {segment} JSON: {failure}")
            }
            Self::DuplicateMember { segment, name } => {
                write!(f, "duplicate JSON key `{name}` in JWT {segment}")
            }
            Self::InvalidSignatureLength { actual } => write!(
                f,
                "invalid service auth JWT signature length: expected 64 bytes, got {actual}"
            ),
            Self::Header(violation) => write!(f, "invalid service auth JWT header: {violation}"),
            Self::UnsupportedAlgorithm { alg } => {
                write!(f, "unsupported service auth JWT algorithm: {alg}")
            }
            Self::Claim { claim, violation } => {
                write!(f, "invalid service auth JWT claim `{claim}`: {violation}")
            }
            Self::AudienceMismatch { expected, actual } => write!(
                f,
                "service auth JWT audience mismatch: expected {}, got {}",
                expected.as_str(),
                actual.as_str()
            ),
            Self::LexiconMethodMismatch { expected, actual } => match actual {
                Some(actual) => write!(
                    f,
                    "service auth JWT lexicon method mismatch: expected {}, got {}",
                    expected.as_str(),
                    actual.as_str()
                ),
                None => write!(
                    f,
                    "service auth JWT missing required lexicon method {}",
                    expected.as_str()
                ),
            },
            Self::TokenExpired {
                exp,
                now_seconds,
                clock_skew_seconds,
            } => write!(
                f,
                "service auth JWT expired (exp={exp}, now={now_seconds}, skew={clock_skew_seconds})"
            ),
            Self::IssuedInFuture {
                iat,
                now_seconds,
                clock_skew_seconds,
            } => write!(
                f,
                "service auth JWT issued in the future (iat={iat}, now={now_seconds}, skew={clock_skew_seconds})"
            ),
            Self::Lifetime(violation) => {
                write!(f, "service auth JWT lifetime is invalid: {violation}")
            }
            Self::AlgorithmKeyMismatch { alg, key_algorithm } => write!(
                f,
                "service auth JWT algorithm {alg} does not match signing key algorithm {key_algorithm:?}"
            ),
            Self::DigestBackend(source) => {
                write!(f, "failed to compute SHA-256 digest for service auth JWT: {source}")
            }
            Self::Verification(source) => {
                write!(f, "service auth JWT signature verification failed: {source}")
            }
            Self::DidResolutionFailed { iss, source } => {
                write!(f, "failed to resolve issuer DID {}: {source}", iss.as_str())
            }
            Self::DocumentDidMismatch { expected, actual } => write!(
                f,
                "resolved DID document id {} does not match JWT issuer {}",
                actual.as_str(),
                expected.as_str()
            ),
            Self::SigningKeyUnparseable { iss, source } => write!(
                f,
                "failed to parse #atproto signing key in DID document for {}: {source}",
                iss.as_str()
            ),
            Self::MissingSigningKey { iss } => write!(
                f,
                "resolved DID document for {} does not contain an #atproto signing key",
                iss.as_str()
            ),
        }
    }
}

impl Error for ServiceAuthFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Base64 { failure, .. } => Some(failure),
            Self::Json { failure, .. } => Some(failure),
            Self::Claim {
                violation: ClaimViolation::InvalidDid { source },
                ..
            } => Some(source),
            Self::Claim {
                violation: ClaimViolation::InvalidNsid { source },
                ..
            } => Some(source),
            Self::DigestBackend(source) => Some(source),
            Self::Verification(source) => Some(source),
            Self::DidResolutionFailed { source, .. } => Some(source),
            Self::SigningKeyUnparseable { source, .. } => Some(source),
            Self::Segments { .. }
            | Self::EmptySegment { .. }
            | Self::DuplicateMember { .. }
            | Self::InvalidSignatureLength { .. }
            | Self::Header(_)
            | Self::UnsupportedAlgorithm { .. }
            | Self::Claim { .. }
            | Self::AudienceMismatch { .. }
            | Self::LexiconMethodMismatch { .. }
            | Self::TokenExpired { .. }
            | Self::IssuedInFuture { .. }
            | Self::Lifetime(_)
            | Self::AlgorithmKeyMismatch { .. }
            | Self::DocumentDidMismatch { .. }
            | Self::MissingSigningKey { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_identity::IdentityFailureKind;

    fn assert_exhaustive_failure(failure: &ServiceAuthFailure) -> &'static str {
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
            ServiceAuthFailure::Claim { claim, violation } => {
                let _ = match claim {
                    ClaimName::Claims => "claims",
                    ClaimName::Iss => "iss",
                    ClaimName::Aud => "aud",
                    ClaimName::Exp => "exp",
                    ClaimName::Iat => "iat",
                    ClaimName::Lxm => "lxm",
                    ClaimName::Jti => "jti",
                };
                match violation {
                    ClaimViolation::NotObject => "claim_not_obj",
                    ClaimViolation::Missing => "claim_missing",
                    ClaimViolation::NotInteger => "claim_not_int",
                    ClaimViolation::NotString => "claim_not_str",
                    ClaimViolation::EmptyString => "claim_empty",
                    ClaimViolation::NullNotAllowed => "claim_null",
                    ClaimViolation::InvalidDid { .. } => "claim_did",
                    ClaimViolation::InvalidNsid { .. } => "claim_nsid",
                }
            }
            ServiceAuthFailure::AudienceMismatch { .. } => "aud_mismatch",
            ServiceAuthFailure::LexiconMethodMismatch { .. } => "lxm_mismatch",
            ServiceAuthFailure::TokenExpired { .. } => "expired",
            ServiceAuthFailure::IssuedInFuture { .. } => "future",
            ServiceAuthFailure::Lifetime(violation) => match violation {
                LifetimeViolation::ExpBeforeIat { .. } => "exp_before_iat",
                LifetimeViolation::ExceedsMaxWithIat { .. } => "exceeds_with_iat",
                LifetimeViolation::ExceedsMaxWithoutIat { .. } => "exceeds_without_iat",
            },
            ServiceAuthFailure::AlgorithmKeyMismatch { .. } => "alg_key",
            ServiceAuthFailure::DigestBackend(_) => "digest",
            ServiceAuthFailure::Verification(_) => "verification",
            ServiceAuthFailure::DidResolutionFailed { .. } => "did_res",
            ServiceAuthFailure::DocumentDidMismatch { .. } => "doc_mismatch",
            ServiceAuthFailure::SigningKeyUnparseable { .. } => "unparseable_key",
            ServiceAuthFailure::MissingSigningKey { .. } => "missing_key",
        }
    }

    #[test]
    fn failure_variants_display_and_source_chains() {
        let did = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
        let did2 = Did::new("did:web:feedgen.example").unwrap();
        let nsid = Nsid::new("app.bsky.feed.getFeedSkeleton").unwrap();

        let serde_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let json_failure = ServiceAuthFailure::Json {
            segment: "header",
            failure: JsonFailure::from_serde(serde_err),
        };
        assert_eq!(assert_exhaustive_failure(&json_failure), "json");
        let hop1 = json_failure.source().expect("JsonFailure");
        assert!(hop1.downcast_ref::<JsonFailure>().is_some());
        assert!(hop1
            .source()
            .and_then(|err| err.downcast_ref::<serde_json::Error>())
            .is_some());
        assert!(!json_failure.to_string().is_empty());

        let syntax_err = necoherence::exact_json::parse_json_text("{").unwrap_err();
        let syntax_json = ServiceAuthFailure::Json {
            segment: "claims",
            failure: JsonFailure::from_syntax(syntax_err),
        };
        assert!(syntax_json
            .source()
            .and_then(|err| err.source())
            .and_then(|err| err.downcast_ref::<necoherence::exact_json::JsonSyntaxFailure>())
            .is_some());

        let digest_err =
            ServiceAuthFailure::DigestBackend(neco_sha2::Sha256Error::MessageTooLong {
                processed: 0,
                appended: 1,
                maximum: 0,
            });
        assert_eq!(assert_exhaustive_failure(&digest_err), "digest");
        assert!(digest_err
            .source()
            .and_then(|err| err.downcast_ref::<neco_sha2::Sha256Error>())
            .is_some());

        let verify_err = ServiceAuthFailure::Verification(DidKeyVerifyFailure::SignatureMismatch {
            algorithm: KeyAlgorithm::P256,
        });
        assert_eq!(assert_exhaustive_failure(&verify_err), "verification");
        assert!(verify_err
            .source()
            .and_then(|err| err.downcast_ref::<DidKeyVerifyFailure>())
            .is_some());

        let did_err = Did::new("not-a-did").unwrap_err();
        let claim_did = ServiceAuthFailure::Claim {
            claim: ClaimName::Iss,
            violation: ClaimViolation::InvalidDid { source: did_err },
        };
        assert_eq!(assert_exhaustive_failure(&claim_did), "claim_did");
        assert!(claim_did
            .source()
            .and_then(|err| err.downcast_ref::<DidError>())
            .is_some());

        let nsid_err = Nsid::new("invalid_nsid").unwrap_err();
        let claim_nsid = ServiceAuthFailure::Claim {
            claim: ClaimName::Lxm,
            violation: ClaimViolation::InvalidNsid { source: nsid_err },
        };
        assert_eq!(assert_exhaustive_failure(&claim_nsid), "claim_nsid");
        assert!(claim_nsid
            .source()
            .and_then(|err| err.downcast_ref::<NsidError>())
            .is_some());

        let id_err = IdentityFailure::new(
            IdentityFailureKind::InvalidSyntax,
            "signing_key",
            "did_document",
            did.as_str(),
            "bad key",
        );
        let unparseable = ServiceAuthFailure::SigningKeyUnparseable {
            iss: did.clone(),
            source: id_err,
        };
        assert_eq!(assert_exhaustive_failure(&unparseable), "unparseable_key");
        assert!(unparseable
            .source()
            .and_then(|err| err.downcast_ref::<IdentityFailure>())
            .is_some());

        let samples = [
            ServiceAuthFailure::Segments { count: 2 },
            ServiceAuthFailure::EmptySegment { segment: "header" },
            ServiceAuthFailure::Base64 {
                segment: "header",
                failure: neco_base64::decode_url_strict("a=").unwrap_err(),
            },
            ServiceAuthFailure::DuplicateMember {
                segment: "header",
                name: "alg".into(),
            },
            ServiceAuthFailure::InvalidSignatureLength { actual: 63 },
            ServiceAuthFailure::Header(HeaderViolation::NotObject),
            ServiceAuthFailure::Header(HeaderViolation::AlgMissingOrNotString),
            ServiceAuthFailure::Header(HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::Crit,
            }),
            ServiceAuthFailure::Header(HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::B64,
            }),
            ServiceAuthFailure::Header(HeaderViolation::TypNotJwt),
            ServiceAuthFailure::UnsupportedAlgorithm {
                alg: "RS256".into(),
            },
            ServiceAuthFailure::Claim {
                claim: ClaimName::Claims,
                violation: ClaimViolation::NotObject,
            },
            ServiceAuthFailure::AudienceMismatch {
                expected: did2.clone(),
                actual: did.clone(),
            },
            ServiceAuthFailure::LexiconMethodMismatch {
                expected: nsid,
                actual: None,
            },
            ServiceAuthFailure::TokenExpired {
                exp: 10,
                now_seconds: 20,
                clock_skew_seconds: 0,
            },
            ServiceAuthFailure::IssuedInFuture {
                iat: 30,
                now_seconds: 20,
                clock_skew_seconds: 0,
            },
            ServiceAuthFailure::Lifetime(LifetimeViolation::ExpBeforeIat { exp: 5, iat: 10 }),
            ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithIat {
                exp: 400,
                iat: 0,
                max_lifetime_seconds: 300,
            }),
            ServiceAuthFailure::Lifetime(LifetimeViolation::ExceedsMaxWithoutIat {
                exp: 400,
                now_seconds: 0,
                clock_skew_seconds: 30,
                max_lifetime_seconds: 300,
            }),
            ServiceAuthFailure::AlgorithmKeyMismatch {
                alg: ServiceAuthAlgorithm::Es256K,
                key_algorithm: KeyAlgorithm::P256,
            },
            ServiceAuthFailure::DocumentDidMismatch {
                expected: did.clone(),
                actual: did2,
            },
            ServiceAuthFailure::MissingSigningKey { iss: did },
        ];
        for sample in &samples {
            assert!(!sample.to_string().is_empty());
            let _ = assert_exhaustive_failure(sample);
        }
    }
}
