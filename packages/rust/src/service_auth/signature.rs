// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::claims::ServiceAuthClaims;
use super::failure::ServiceAuthFailure;
use super::syntax::{ServiceAuthAlgorithm, UnverifiedServiceAuth};
use neco_atproto_identity::did_key::{ParsedDidKey, SRule};
use neco_sha2::Sha256;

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

pub(super) fn verify_unverified_with_key(
    unverified: UnverifiedServiceAuth,
    signing_key: &ParsedDidKey,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    if unverified.alg().key_algorithm() != signing_key.algorithm() {
        return Err(ServiceAuthFailure::AlgorithmKeyMismatch {
            alg: unverified.alg(),
            key_algorithm: signing_key.algorithm(),
        });
    }
    let digest = Sha256::digest(unverified.signing_input().as_bytes())
        .map_err(ServiceAuthFailure::DigestBackend)?;
    signing_key
        .verify_prehash(&digest, unverified.signature(), SRule::NormalizeHighS)
        .map_err(ServiceAuthFailure::Verification)?;
    let alg = unverified.alg();
    let claims = unverified.claims().clone();
    Ok(VerifiedServiceAuth {
        alg,
        claims,
        signing_key: signing_key.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_auth::syntax::parse_service_auth_jwt;
    use neco_atproto_core::{Did, Nsid};
    use neco_atproto_identity::did_key::{DidKeyVerifyFailure, KeyAlgorithm};
    use neco_atproto_identity::test_support::TestSigner;
    use neco_atproto_identity::EcdsaSignature;

    fn sample_claims_json() -> &'static [u8] {
        br#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1700000120}"#
    }

    #[test]
    fn signature_layer_accepts_high_s_and_rfc7515_a3_and_rejects_mismatch_or_tamper() {
        let secp = TestSigner::secp256k1(11).unwrap();
        let p256 = TestSigner::p256(22).unwrap();
        let secp_key = secp.parsed_key().unwrap();
        let p256_key = p256.parsed_key().unwrap();

        let secp_token = secp
            .sign_jwt(br#"{"alg":"ES256K"}"#, sample_claims_json())
            .unwrap();
        let unverified_secp = parse_service_auth_jwt(&secp_token).unwrap();
        assert!(matches!(
            verify_unverified_with_key(unverified_secp, &p256_key).unwrap_err(),
            ServiceAuthFailure::AlgorithmKeyMismatch {
                alg: ServiceAuthAlgorithm::Es256K,
                key_algorithm: KeyAlgorithm::P256,
            }
        ));

        let high_s_es256k = secp
            .sign_jwt_high_s(br#"{"alg":"ES256K"}"#, sample_claims_json())
            .unwrap();
        let unverified_high_s_k = parse_service_auth_jwt(&high_s_es256k).unwrap();
        assert!(verify_unverified_with_key(unverified_high_s_k, &secp_key).is_ok());

        let high_s_es256 = p256
            .sign_jwt_high_s(br#"{"alg":"ES256"}"#, sample_claims_json())
            .unwrap();
        let unverified_high_s_p = parse_service_auth_jwt(&high_s_es256).unwrap();
        assert!(verify_unverified_with_key(unverified_high_s_p, &p256_key).is_ok());

        let parts: Vec<&str> = secp_token.split('.').collect();
        let mut sig_bytes = neco_base64::decode_url_strict(parts[2]).unwrap();
        sig_bytes[0] ^= 0xff;
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            neco_base64::encode_url(&sig_bytes)
        );
        let unverified_tampered = parse_service_auth_jwt(&tampered).unwrap();
        assert!(matches!(
            verify_unverified_with_key(unverified_tampered, &secp_key).unwrap_err(),
            ServiceAuthFailure::Verification(DidKeyVerifyFailure::SignatureMismatch { .. })
        ));

        let x =
            neco_base64::decode_url_strict("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU").unwrap();
        let y =
            neco_base64::decode_url_strict("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0").unwrap();
        let mut sec1 = [0u8; 33];
        sec1[0] = if (y[31] & 1) == 1 { 0x03 } else { 0x02 };
        sec1[1..33].copy_from_slice(&x);
        let rfc_key = ParsedDidKey::new(KeyAlgorithm::P256, &sec1).unwrap();

        let signing_input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
        let sig_bytes = neco_base64::decode_url_strict(
            "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
        )
        .unwrap();
        let rfc_sig = EcdsaSignature::from_bytes(&sig_bytes).unwrap();
        let rfc_unverified = UnverifiedServiceAuth::from_parts(
            ServiceAuthAlgorithm::Es256,
            ServiceAuthClaims {
                iss: Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap(),
                aud: Did::new("did:web:feedgen.example").unwrap(),
                exp: 1_300_819_380,
                iat: None,
                lxm: Some(Nsid::new("app.bsky.feed.getFeedSkeleton").unwrap()),
                jti: None,
            },
            signing_input.to_owned(),
            rfc_sig,
        );
        assert!(verify_unverified_with_key(rfc_unverified, &rfc_key).is_ok());
    }
}
