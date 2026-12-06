use neco_atproto_core::{Did, Nsid};
use neco_atproto_identity::did_key::{KeyAlgorithm, ParsedDidKey};
use neco_atproto_identity::{IdentityFailure, IdentityResolver};
use neco_sha2::Sha256;
use serde_json::Value;
use std::error::Error;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAuthAlgorithm {
    Es256K,
    Es256,
}

impl ServiceAuthAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256K => "ES256K",
            Self::Es256 => "ES256",
        }
    }

    pub fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Es256K => KeyAlgorithm::Secp256k1,
            Self::Es256 => KeyAlgorithm::P256,
        }
    }
}

impl fmt::Display for ServiceAuthAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAuthClaims {
    pub iss: Did,
    pub aud: Did,
    pub exp: i64,
    pub iat: Option<i64>,
    pub lxm: Option<Nsid>,
    pub jti: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedServiceAuth {
    alg: ServiceAuthAlgorithm,
    claims: ServiceAuthClaims,
    signing_input: String,
    signature: [u8; 64],
}

impl UnverifiedServiceAuth {
    pub fn alg(&self) -> ServiceAuthAlgorithm {
        self.alg
    }

    pub fn claims(&self) -> &ServiceAuthClaims {
        &self.claims
    }

    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }

    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAuthPolicy {
    pub expected_aud: Did,
    pub expected_lxm: Option<Nsid>,
    pub now_seconds: i64,
    pub clock_skew_seconds: u64,
    pub max_lifetime_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceAuth {
    alg: ServiceAuthAlgorithm,
    claims: ServiceAuthClaims,
    signing_key: ParsedDidKey,
}

impl VerifiedServiceAuth {
    pub fn alg(&self) -> ServiceAuthAlgorithm {
        self.alg
    }

    pub fn claims(&self) -> &ServiceAuthClaims {
        &self.claims
    }

    pub fn signing_key(&self) -> &ParsedDidKey {
        &self.signing_key
    }
}

#[derive(Debug)]
pub enum ServiceAuthFailure {
    MalformedToken {
        detail: String,
    },
    InvalidEncoding {
        segment: &'static str,
        source: neco_base64::Base64Error,
    },
    InvalidHeaderJson {
        source: serde_json::Error,
    },
    InvalidHeader {
        detail: String,
    },
    UnsupportedAlgorithm {
        alg: String,
    },
    UnsupportedHeaderParameter {
        parameter: &'static str,
    },
    InvalidClaimsJson {
        source: serde_json::Error,
    },
    InvalidClaim {
        claim: &'static str,
        detail: String,
    },
    InvalidSignatureLength {
        actual: usize,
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
    InvalidTokenLifetime {
        exp: i64,
        iat: Option<i64>,
        max_lifetime_seconds: Option<u64>,
    },
    AlgorithmKeyMismatch {
        alg: ServiceAuthAlgorithm,
        key_algorithm: KeyAlgorithm,
    },
    DigestFailure {
        source: neco_sha2::Sha256Error,
    },
    InvalidSignature {
        source: IdentityFailure,
    },
    DidResolutionFailed {
        iss: Did,
        source: IdentityFailure,
    },
    DocumentDidMismatch {
        expected: Did,
        actual: Did,
    },
    MissingSigningKey {
        iss: Did,
    },
}

impl fmt::Display for ServiceAuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedToken { detail } => {
                write!(f, "malformed service auth JWT: {detail}")
            }
            Self::InvalidEncoding { segment, source } => {
                write!(f, "invalid base64url encoding in JWT {segment}: {source}")
            }
            Self::InvalidHeaderJson { source } => {
                write!(f, "invalid service auth JWT header JSON: {source}")
            }
            Self::InvalidHeader { detail } => {
                write!(f, "invalid service auth JWT header: {detail}")
            }
            Self::UnsupportedAlgorithm { alg } => {
                write!(f, "unsupported service auth JWT algorithm: {alg}")
            }
            Self::UnsupportedHeaderParameter { parameter } => {
                write!(
                    f,
                    "unsupported service auth JWT header parameter: {parameter}"
                )
            }
            Self::InvalidClaimsJson { source } => {
                write!(f, "invalid service auth JWT claims JSON: {source}")
            }
            Self::InvalidClaim { claim, detail } => {
                write!(f, "invalid service auth JWT claim `{claim}`: {detail}")
            }
            Self::InvalidSignatureLength { actual } => {
                write!(
                    f,
                    "invalid service auth JWT signature length: expected 64 bytes, got {actual}"
                )
            }
            Self::AudienceMismatch { expected, actual } => {
                write!(
                    f,
                    "service auth JWT audience mismatch: expected {}, got {}",
                    expected.as_str(),
                    actual.as_str()
                )
            }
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
            Self::InvalidTokenLifetime {
                exp,
                iat,
                max_lifetime_seconds,
            } => write!(
                f,
                "service auth JWT lifetime is invalid (exp={exp}, iat={iat:?}, max_lifetime_seconds={max_lifetime_seconds:?})"
            ),
            Self::AlgorithmKeyMismatch { alg, key_algorithm } => write!(
                f,
                "service auth JWT algorithm {alg} does not match signing key algorithm {key_algorithm:?}"
            ),
            Self::DigestFailure { source } => {
                write!(f, "failed to compute SHA-256 digest for service auth JWT: {source}")
            }
            Self::InvalidSignature { source } => {
                write!(f, "service auth JWT signature verification failed: {source}")
            }
            Self::DidResolutionFailed { iss, source } => write!(
                f,
                "failed to resolve issuer DID {}: {source}",
                iss.as_str()
            ),
            Self::DocumentDidMismatch { expected, actual } => write!(
                f,
                "resolved DID document id {} does not match JWT issuer {}",
                actual.as_str(),
                expected.as_str()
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
            Self::InvalidEncoding { source, .. } => Some(source),
            Self::InvalidHeaderJson { source } => Some(source),
            Self::InvalidClaimsJson { source } => Some(source),
            Self::DigestFailure { source } => Some(source),
            Self::InvalidSignature { source } => Some(source),
            Self::DidResolutionFailed { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub fn parse_service_auth_jwt(token: &str) -> Result<UnverifiedServiceAuth, ServiceAuthFailure> {
    let mut parts = token.split('.');
    let (Some(encoded_header), Some(encoded_payload), Some(encoded_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServiceAuthFailure::MalformedToken {
            detail: "expected exactly 3 dot-separated JWT segments".to_owned(),
        });
    };
    if encoded_header.is_empty() || encoded_payload.is_empty() || encoded_signature.is_empty() {
        return Err(ServiceAuthFailure::MalformedToken {
            detail: "JWT segments must not be empty".to_owned(),
        });
    }

    let header_bytes = neco_base64::decode_url_strict(encoded_header).map_err(|source| {
        ServiceAuthFailure::InvalidEncoding {
            segment: "header",
            source,
        }
    })?;
    let payload_bytes = neco_base64::decode_url_strict(encoded_payload).map_err(|source| {
        ServiceAuthFailure::InvalidEncoding {
            segment: "payload",
            source,
        }
    })?;
    let signature_bytes = neco_base64::decode_url_strict(encoded_signature).map_err(|source| {
        ServiceAuthFailure::InvalidEncoding {
            segment: "signature",
            source,
        }
    })?;

    let alg = parse_header(&header_bytes)?;
    let claims = parse_claims(&payload_bytes)?;
    let signature: [u8; 64] = signature_bytes.try_into().map_err(|bytes: Vec<u8>| {
        ServiceAuthFailure::InvalidSignatureLength {
            actual: bytes.len(),
        }
    })?;

    Ok(UnverifiedServiceAuth {
        alg,
        claims,
        signing_input: format!("{encoded_header}.{encoded_payload}"),
        signature,
    })
}

pub fn verify_service_auth_jwt(
    token: &str,
    signing_key: &ParsedDidKey,
    policy: &ServiceAuthPolicy,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    let unverified = parse_service_auth_jwt(token)?;
    validate_policy(&unverified.claims, policy)?;
    verify_unverified_with_key(unverified, signing_key)
}

pub fn verify_service_auth_with_resolver<R: IdentityResolver>(
    token: &str,
    resolver: &mut R,
    policy: &ServiceAuthPolicy,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    let unverified = parse_service_auth_jwt(token)?;
    validate_policy(&unverified.claims, policy)?;
    let doc = resolver
        .resolve_did(&unverified.claims.iss)
        .map_err(|source| ServiceAuthFailure::DidResolutionFailed {
            iss: unverified.claims.iss.clone(),
            source,
        })?;
    if doc.id() != &unverified.claims.iss {
        return Err(ServiceAuthFailure::DocumentDidMismatch {
            expected: unverified.claims.iss.clone(),
            actual: doc.id().clone(),
        });
    }
    let signing_key = doc
        .signing_key()
        .ok_or_else(|| ServiceAuthFailure::MissingSigningKey {
            iss: unverified.claims.iss.clone(),
        })?;
    verify_unverified_with_key(unverified, signing_key)
}

fn parse_header(bytes: &[u8]) -> Result<ServiceAuthAlgorithm, ServiceAuthFailure> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|source| ServiceAuthFailure::InvalidHeaderJson { source })?;
    let object = value
        .as_object()
        .ok_or_else(|| ServiceAuthFailure::InvalidHeader {
            detail: "header must be a JSON object".to_owned(),
        })?;

    if object.contains_key("crit") {
        return Err(ServiceAuthFailure::UnsupportedHeaderParameter { parameter: "crit" });
    }
    if object.contains_key("b64") {
        return Err(ServiceAuthFailure::UnsupportedHeaderParameter { parameter: "b64" });
    }

    if let Some(typ) = object.get("typ") {
        match typ.as_str() {
            Some("JWT") => {}
            Some(other) => {
                return Err(ServiceAuthFailure::InvalidHeader {
                    detail: format!("unsupported typ `{other}`"),
                });
            }
            None => {
                return Err(ServiceAuthFailure::InvalidHeader {
                    detail: "typ must be the string `JWT`".to_owned(),
                });
            }
        }
    }

    let alg_str = object.get("alg").and_then(Value::as_str).ok_or_else(|| {
        ServiceAuthFailure::InvalidHeader {
            detail: "alg must be a string".to_owned(),
        }
    })?;
    match alg_str {
        "ES256K" => Ok(ServiceAuthAlgorithm::Es256K),
        "ES256" => Ok(ServiceAuthAlgorithm::Es256),
        other => Err(ServiceAuthFailure::UnsupportedAlgorithm {
            alg: other.to_owned(),
        }),
    }
}

fn parse_claims(bytes: &[u8]) -> Result<ServiceAuthClaims, ServiceAuthFailure> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|source| ServiceAuthFailure::InvalidClaimsJson { source })?;
    let object = value
        .as_object()
        .ok_or_else(|| ServiceAuthFailure::InvalidClaim {
            claim: "claims",
            detail: "payload must be a JSON object".to_owned(),
        })?;

    let iss_str = object.get("iss").and_then(Value::as_str).ok_or_else(|| {
        ServiceAuthFailure::InvalidClaim {
            claim: "iss",
            detail: "iss must be a string".to_owned(),
        }
    })?;
    let iss = Did::new(iss_str).map_err(|err| ServiceAuthFailure::InvalidClaim {
        claim: "iss",
        detail: format!("invalid DID: {err}"),
    })?;

    let aud_str = object.get("aud").and_then(Value::as_str).ok_or_else(|| {
        ServiceAuthFailure::InvalidClaim {
            claim: "aud",
            detail: "aud must be a string".to_owned(),
        }
    })?;
    let aud = Did::new(aud_str).map_err(|err| ServiceAuthFailure::InvalidClaim {
        claim: "aud",
        detail: format!("invalid DID: {err}"),
    })?;

    let exp = object.get("exp").and_then(Value::as_i64).ok_or_else(|| {
        ServiceAuthFailure::InvalidClaim {
            claim: "exp",
            detail: "exp must be an integer UNIX timestamp".to_owned(),
        }
    })?;

    let iat = match object.get("iat") {
        None => None,
        Some(value) => Some(
            value
                .as_i64()
                .ok_or_else(|| ServiceAuthFailure::InvalidClaim {
                    claim: "iat",
                    detail: "iat must be an integer UNIX timestamp".to_owned(),
                })?,
        ),
    };

    let lxm = match object.get("lxm") {
        None => None,
        Some(value) => {
            let lxm_str = value
                .as_str()
                .ok_or_else(|| ServiceAuthFailure::InvalidClaim {
                    claim: "lxm",
                    detail: "lxm must be a string".to_owned(),
                })?;
            Some(
                Nsid::new(lxm_str).map_err(|err| ServiceAuthFailure::InvalidClaim {
                    claim: "lxm",
                    detail: format!("invalid NSID: {err}"),
                })?,
            )
        }
    };

    let jti = match object.get("jti") {
        None => None,
        Some(value) => {
            let jti_str = value
                .as_str()
                .ok_or_else(|| ServiceAuthFailure::InvalidClaim {
                    claim: "jti",
                    detail: "jti must be a string".to_owned(),
                })?;
            if jti_str.is_empty() {
                return Err(ServiceAuthFailure::InvalidClaim {
                    claim: "jti",
                    detail: "jti must not be empty".to_owned(),
                });
            }
            Some(jti_str.to_owned())
        }
    };

    Ok(ServiceAuthClaims {
        iss,
        aud,
        exp,
        iat,
        lxm,
        jti,
    })
}

fn validate_policy(
    claims: &ServiceAuthClaims,
    policy: &ServiceAuthPolicy,
) -> Result<(), ServiceAuthFailure> {
    if claims.aud != policy.expected_aud {
        return Err(ServiceAuthFailure::AudienceMismatch {
            expected: policy.expected_aud.clone(),
            actual: claims.aud.clone(),
        });
    }

    if let Some(expected_lxm) = &policy.expected_lxm {
        if claims.lxm.as_ref() != Some(expected_lxm) {
            return Err(ServiceAuthFailure::LexiconMethodMismatch {
                expected: expected_lxm.clone(),
                actual: claims.lxm.clone(),
            });
        }
    }

    let exp = i128::from(claims.exp);
    let now = i128::from(policy.now_seconds);
    let skew = i128::from(policy.clock_skew_seconds);

    if exp <= now - skew {
        return Err(ServiceAuthFailure::TokenExpired {
            exp: claims.exp,
            now_seconds: policy.now_seconds,
            clock_skew_seconds: policy.clock_skew_seconds,
        });
    }

    if let Some(iat_value) = claims.iat {
        let iat = i128::from(iat_value);
        if iat > now + skew {
            return Err(ServiceAuthFailure::IssuedInFuture {
                iat: iat_value,
                now_seconds: policy.now_seconds,
                clock_skew_seconds: policy.clock_skew_seconds,
            });
        }
        if exp < iat {
            return Err(ServiceAuthFailure::InvalidTokenLifetime {
                exp: claims.exp,
                iat: Some(iat_value),
                max_lifetime_seconds: policy.max_lifetime_seconds,
            });
        }
        if let Some(max_lifetime) = policy.max_lifetime_seconds {
            if exp - iat > i128::from(max_lifetime) {
                return Err(ServiceAuthFailure::InvalidTokenLifetime {
                    exp: claims.exp,
                    iat: Some(iat_value),
                    max_lifetime_seconds: Some(max_lifetime),
                });
            }
        }
    } else if let Some(max_lifetime) = policy.max_lifetime_seconds {
        if exp > now + skew + i128::from(max_lifetime) {
            return Err(ServiceAuthFailure::InvalidTokenLifetime {
                exp: claims.exp,
                iat: None,
                max_lifetime_seconds: Some(max_lifetime),
            });
        }
    }

    Ok(())
}

fn verify_unverified_with_key(
    unverified: UnverifiedServiceAuth,
    signing_key: &ParsedDidKey,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    if unverified.alg.key_algorithm() != signing_key.algorithm() {
        return Err(ServiceAuthFailure::AlgorithmKeyMismatch {
            alg: unverified.alg,
            key_algorithm: signing_key.algorithm(),
        });
    }
    let digest = Sha256::digest(unverified.signing_input.as_bytes())
        .map_err(|source| ServiceAuthFailure::DigestFailure { source })?;
    signing_key
        .verify_prehash(&digest, &unverified.signature)
        .map_err(|source| ServiceAuthFailure::InvalidSignature { source })?;
    Ok(VerifiedServiceAuth {
        alg: unverified.alg,
        claims: unverified.claims,
        signing_key: signing_key.clone(),
    })
}
