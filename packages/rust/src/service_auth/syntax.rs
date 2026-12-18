// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::claims::{parse_claims, ServiceAuthClaims};
use super::failure::{HeaderViolation, ServiceAuthFailure, UnsupportedHeaderParameter};
use crate::json_failure::JsonFailure;
use neco_atproto_identity::did_key::KeyAlgorithm;
use neco_atproto_identity::EcdsaSignature;
use necoherence::exact_json::{parse_json_text, JsonSyntaxFailure, JsonValue};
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
pub struct UnverifiedServiceAuth {
    alg: ServiceAuthAlgorithm,
    claims: ServiceAuthClaims,
    signing_input: String,
    signature: EcdsaSignature,
}

impl UnverifiedServiceAuth {
    #[cfg(test)]
    pub(super) fn from_parts(
        alg: ServiceAuthAlgorithm,
        claims: ServiceAuthClaims,
        signing_input: String,
        signature: EcdsaSignature,
    ) -> Self {
        Self {
            alg,
            claims,
            signing_input,
            signature,
        }
    }

    pub fn alg(&self) -> ServiceAuthAlgorithm {
        self.alg
    }

    pub fn claims(&self) -> &ServiceAuthClaims {
        &self.claims
    }

    pub fn signing_input(&self) -> &str {
        &self.signing_input
    }

    pub fn signature(&self) -> &EcdsaSignature {
        &self.signature
    }
}

pub fn parse_service_auth_jwt(token: &str) -> Result<UnverifiedServiceAuth, ServiceAuthFailure> {
    let mut parts = token.split('.');
    let (Some(encoded_header), Some(encoded_payload), Some(encoded_signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ServiceAuthFailure::Segments {
            count: token.split('.').count(),
        });
    };
    if encoded_header.is_empty() {
        return Err(ServiceAuthFailure::EmptySegment { segment: "header" });
    }
    if encoded_payload.is_empty() {
        return Err(ServiceAuthFailure::EmptySegment { segment: "payload" });
    }
    if encoded_signature.is_empty() {
        return Err(ServiceAuthFailure::EmptySegment {
            segment: "signature",
        });
    }

    let header_bytes = neco_base64::decode_url_strict(encoded_header).map_err(|failure| {
        ServiceAuthFailure::Base64 {
            segment: "header",
            failure,
        }
    })?;
    let payload_bytes = neco_base64::decode_url_strict(encoded_payload).map_err(|failure| {
        ServiceAuthFailure::Base64 {
            segment: "payload",
            failure,
        }
    })?;
    let signature_bytes = neco_base64::decode_url_strict(encoded_signature).map_err(|failure| {
        ServiceAuthFailure::Base64 {
            segment: "signature",
            failure,
        }
    })?;

    let header_value = parse_json_segment("header", &header_bytes)?;
    let alg = parse_header(&header_value)?;
    let claims_value = parse_json_segment("claims", &payload_bytes)?;
    let claims = parse_claims(&claims_value)?;
    let signature = EcdsaSignature::from_bytes(&signature_bytes).map_err(|len| {
        ServiceAuthFailure::InvalidSignatureLength {
            actual: len.actual(),
        }
    })?;

    Ok(UnverifiedServiceAuth {
        alg,
        claims,
        signing_input: format!("{encoded_header}.{encoded_payload}"),
        signature,
    })
}

fn parse_json_segment(
    segment: &'static str,
    bytes: &[u8],
) -> Result<JsonValue, ServiceAuthFailure> {
    let text = std::str::from_utf8(bytes).map_err(|err| ServiceAuthFailure::Json {
        segment,
        failure: JsonFailure::from_utf8(err),
    })?;
    parse_json_text(text).map_err(|err| match err {
        JsonSyntaxFailure::DuplicateKey { name, .. } => {
            ServiceAuthFailure::DuplicateMember { segment, name }
        }
        other => ServiceAuthFailure::Json {
            segment,
            failure: JsonFailure::from_syntax(other),
        },
    })
}

fn find_member<'a>(members: &'a [(String, JsonValue)], key: &str) -> Option<&'a JsonValue> {
    members
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn parse_header(value: &JsonValue) -> Result<ServiceAuthAlgorithm, ServiceAuthFailure> {
    let JsonValue::Obj(members) = value else {
        return Err(ServiceAuthFailure::Header(HeaderViolation::NotObject));
    };

    if find_member(members, "crit").is_some() {
        return Err(ServiceAuthFailure::Header(
            HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::Crit,
            },
        ));
    }
    if find_member(members, "b64").is_some() {
        return Err(ServiceAuthFailure::Header(
            HeaderViolation::UnsupportedParameter {
                parameter: UnsupportedHeaderParameter::B64,
            },
        ));
    }

    if let Some(typ) = find_member(members, "typ") {
        match typ {
            JsonValue::Str(text) if text == "JWT" => {}
            _ => return Err(ServiceAuthFailure::Header(HeaderViolation::TypNotJwt)),
        }
    }

    let Some(JsonValue::Str(alg_str)) = find_member(members, "alg") else {
        return Err(ServiceAuthFailure::Header(
            HeaderViolation::AlgMissingOrNotString,
        ));
    };
    match alg_str.as_str() {
        "ES256K" => Ok(ServiceAuthAlgorithm::Es256K),
        "ES256" => Ok(ServiceAuthAlgorithm::Es256),
        other => Err(ServiceAuthFailure::UnsupportedAlgorithm {
            alg: other.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn make_token(header: &[u8], payload: &[u8], sig: &[u8]) -> String {
        format!(
            "{}.{}.{}",
            neco_base64::encode_url(header),
            neco_base64::encode_url(payload),
            neco_base64::encode_url(sig)
        )
    }

    const VALID_CLAIMS: &[u8] = br#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1700000120}"#;

    #[test]
    fn syntax_rejects_segment_counts_empty_segments_base64_and_signature_length() {
        assert!(matches!(
            parse_service_auth_jwt("only-one").unwrap_err(),
            ServiceAuthFailure::Segments { count: 1 }
        ));
        assert!(matches!(
            parse_service_auth_jwt("two.parts").unwrap_err(),
            ServiceAuthFailure::Segments { count: 2 }
        ));
        assert!(matches!(
            parse_service_auth_jwt("a.b.c.d").unwrap_err(),
            ServiceAuthFailure::Segments { count: 4 }
        ));
        assert!(matches!(
            parse_service_auth_jwt(".b.c").unwrap_err(),
            ServiceAuthFailure::EmptySegment { segment: "header" }
        ));
        assert!(matches!(
            parse_service_auth_jwt("a..c").unwrap_err(),
            ServiceAuthFailure::EmptySegment { segment: "payload" }
        ));
        assert!(matches!(
            parse_service_auth_jwt("a.b.").unwrap_err(),
            ServiceAuthFailure::EmptySegment {
                segment: "signature"
            }
        ));

        let valid_b64 = neco_base64::encode_url(br#"{"alg":"ES256K"}"#);
        let padded = format!("{valid_b64}=");
        let err = parse_service_auth_jwt(&format!("{padded}.{valid_b64}.{valid_b64}")).unwrap_err();
        assert!(matches!(
            err,
            ServiceAuthFailure::Base64 {
                segment: "header",
                ..
            }
        ));

        let sig_encoded = neco_base64::encode_url(&[0u8; 64]);
        let noncanonical = format!(
            "{}.{}.{}B",
            neco_base64::encode_url(br#"{"alg":"ES256K"}"#),
            neco_base64::encode_url(VALID_CLAIMS),
            &sig_encoded[..sig_encoded.len() - 1]
        );
        assert!(matches!(
            parse_service_auth_jwt(&noncanonical).unwrap_err(),
            ServiceAuthFailure::Base64 {
                segment: "signature",
                ..
            }
        ));

        let short_sig = make_token(br#"{"alg":"ES256K"}"#, VALID_CLAIMS, &[0u8; 63]);
        assert!(matches!(
            parse_service_auth_jwt(&short_sig).unwrap_err(),
            ServiceAuthFailure::InvalidSignatureLength { actual: 63 }
        ));
    }

    #[test]
    fn syntax_rejects_header_violations_and_duplicate_keys_in_all_positions() {
        for (raw_header, check) in [
            (br#"["not-object"]"#.as_slice(), HeaderViolation::NotObject),
            (br#"{}"#.as_slice(), HeaderViolation::AlgMissingOrNotString),
            (
                br#"{"alg":123}"#.as_slice(),
                HeaderViolation::AlgMissingOrNotString,
            ),
            (
                br#"{"alg":"ES256K","crit":["exp"]}"#.as_slice(),
                HeaderViolation::UnsupportedParameter {
                    parameter: UnsupportedHeaderParameter::Crit,
                },
            ),
            (
                br#"{"alg":"ES256K","b64":false}"#.as_slice(),
                HeaderViolation::UnsupportedParameter {
                    parameter: UnsupportedHeaderParameter::B64,
                },
            ),
            (
                br#"{"alg":"ES256K","typ":"dpop+jwt"}"#.as_slice(),
                HeaderViolation::TypNotJwt,
            ),
        ] {
            let token = make_token(raw_header, VALID_CLAIMS, &[0u8; 64]);
            let err = parse_service_auth_jwt(&token).unwrap_err();
            assert!(matches!(err, ServiceAuthFailure::Header(v) if v == check));
        }

        let unsupported_alg = make_token(br#"{"alg":"RS256"}"#, VALID_CLAIMS, &[0u8; 64]);
        assert!(matches!(
            parse_service_auth_jwt(&unsupported_alg).unwrap_err(),
            ServiceAuthFailure::UnsupportedAlgorithm { ref alg } if alg == "RS256"
        ));

        let invalid_json = make_token(b"not-json", VALID_CLAIMS, &[0u8; 64]);
        let err = parse_service_auth_jwt(&invalid_json).unwrap_err();
        assert!(matches!(
            err,
            ServiceAuthFailure::Json {
                segment: "header",
                ..
            }
        ));
        assert!(err.source().is_some());

        for dup_header in [
            br#"{"alg":"ES256K","alg":"ES256","typ":"JWT","x":1}"#.as_slice(),
            br#"{"typ":"JWT","alg":"ES256K","alg":"ES256","x":1}"#.as_slice(),
            br#"{"typ":"JWT","x":1,"alg":"ES256K","alg":"ES256"}"#.as_slice(),
        ] {
            let token = make_token(dup_header, VALID_CLAIMS, &[0u8; 64]);
            assert!(matches!(
                parse_service_auth_jwt(&token).unwrap_err(),
                ServiceAuthFailure::DuplicateMember { segment: "header", ref name } if name == "alg"
            ));
        }

        for dup_claims in [
            br#"{"iss":"did:plc:a","iss":"did:plc:b","aud":"did:web:a","exp":1}"#.as_slice(),
            br#"{"aud":"did:web:a","iss":"did:plc:a","iss":"did:plc:b","exp":1}"#.as_slice(),
            br#"{"aud":"did:web:a","exp":1,"iss":"did:plc:a","iss":"did:plc:b"}"#.as_slice(),
        ] {
            let token = make_token(br#"{"alg":"ES256K"}"#, dup_claims, &[0u8; 64]);
            assert!(matches!(
                parse_service_auth_jwt(&token).unwrap_err(),
                ServiceAuthFailure::DuplicateMember { segment: "claims", ref name } if name == "iss"
            ));
        }
    }
}
