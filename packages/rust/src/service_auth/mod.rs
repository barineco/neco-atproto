// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

mod claims;
mod failure;
mod resolution;
mod signature;
mod syntax;

pub use claims::{ServiceAuthClaims, ServiceAuthPolicy};
pub use failure::{
    ClaimName, ClaimViolation, HeaderViolation, LifetimeViolation, ServiceAuthFailure,
    UnsupportedHeaderParameter,
};
pub use signature::VerifiedServiceAuth;
pub use syntax::{parse_service_auth_jwt, ServiceAuthAlgorithm, UnverifiedServiceAuth};

use neco_atproto_identity::did_key::ParsedDidKey;
use neco_atproto_identity::IdentityResolver;

pub fn verify_service_auth_jwt(
    token: &str,
    signing_key: &ParsedDidKey,
    policy: &ServiceAuthPolicy,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    let unverified = syntax::parse_service_auth_jwt(token)?;
    claims::validate_policy(unverified.claims(), policy)?;
    signature::verify_unverified_with_key(unverified, signing_key)
}

pub fn verify_service_auth_with_resolver<R: IdentityResolver>(
    token: &str,
    resolver: &mut R,
    policy: &ServiceAuthPolicy,
) -> Result<VerifiedServiceAuth, ServiceAuthFailure> {
    let unverified = syntax::parse_service_auth_jwt(token)?;
    claims::validate_policy(unverified.claims(), policy)?;
    let signing_key = resolution::resolve_signing_key(&unverified.claims().iss, resolver)?;
    signature::verify_unverified_with_key(unverified, &signing_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::Did;
    use neco_atproto_identity::test_support::TestSigner;

    #[test]
    fn module_reexports_and_verify_entry_point_roundtrip() {
        let signer = TestSigner::secp256k1(7).unwrap();
        let key = signer.parsed_key().unwrap();
        let token = signer
            .sign_jwt(
                br#"{"alg":"ES256K","typ":"JWT"}"#,
                br#"{"iss":"did:plc:z72i7hdynmk6r22z27h6tvur","aud":"did:web:feedgen.example","exp":1700000120}"#,
            )
            .unwrap();
        let policy = ServiceAuthPolicy {
            expected_aud: Did::new("did:web:feedgen.example").unwrap(),
            expected_lxm: None,
            now_seconds: 1_700_000_000,
            clock_skew_seconds: 30,
            max_lifetime_seconds: Some(300),
        };
        let verified = verify_service_auth_jwt(&token, &key, &policy).unwrap();
        assert_eq!(verified.alg(), ServiceAuthAlgorithm::Es256K);
        assert_eq!(verified.signing_key(), &key);
    }
}
