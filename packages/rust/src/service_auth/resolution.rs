// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use super::failure::ServiceAuthFailure;
use neco_atproto_core::Did;
use neco_atproto_identity::did_key::ParsedDidKey;
use neco_atproto_identity::IdentityResolver;

pub(super) fn resolve_signing_key<R: IdentityResolver>(
    iss: &Did,
    resolver: &mut R,
) -> Result<ParsedDidKey, ServiceAuthFailure> {
    let doc =
        resolver
            .resolve_did(iss)
            .map_err(|source| ServiceAuthFailure::DidResolutionFailed {
                iss: iss.clone(),
                source,
            })?;
    if doc.id() != iss {
        return Err(ServiceAuthFailure::DocumentDidMismatch {
            expected: iss.clone(),
            actual: doc.id().clone(),
        });
    }
    match doc.signing_key() {
        Ok(Some(key)) => Ok(key.clone()),
        Ok(None) => Err(ServiceAuthFailure::MissingSigningKey { iss: iss.clone() }),
        Err(source) => Err(ServiceAuthFailure::SigningKeyUnparseable {
            iss: iss.clone(),
            source: source.clone(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::AtIdentifier;
    use neco_atproto_core::Handle;
    use neco_atproto_identity::did_key::encode_did_key;
    use neco_atproto_identity::test_support::TestSigner;
    use neco_atproto_identity::{
        decode_did_document, DidDocument, IdentityFailure, IdentityFailureKind, IdentityInfo,
        SourceKind,
    };
    use std::error::Error;

    struct StubResolver {
        calls: usize,
        response: Result<DidDocument, IdentityFailure>,
    }

    impl IdentityResolver for StubResolver {
        fn resolve_handle(&mut self, _handle: &Handle) -> Result<Did, IdentityFailure> {
            unreachable!("resolve_handle unused")
        }

        fn resolve_did(&mut self, _did: &Did) -> Result<DidDocument, IdentityFailure> {
            self.calls += 1;
            self.response.clone()
        }

        fn resolve_identity(
            &mut self,
            _identifier: &AtIdentifier,
        ) -> Result<IdentityInfo, IdentityFailure> {
            unreachable!("resolve_identity unused")
        }
    }

    fn doc_with_methods(did: &Did, methods_json: serde_json::Value) -> DidDocument {
        let doc_json = serde_json::json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/multikey/v1"
            ],
            "id": did.as_str(),
            "verificationMethod": methods_json
        });
        let bytes = serde_json::to_vec(&doc_json).unwrap();
        decode_did_document(did, &bytes, "stub-resolver", SourceKind::Fixture).unwrap()
    }

    #[test]
    fn signing_key_mapping_and_resolution_failures() {
        let iss = Did::new("did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
        let other = Did::new("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap();
        let key = TestSigner::secp256k1(1).unwrap().parsed_key().unwrap();
        let multibase = encode_did_key(&key)
            .strip_prefix("did:key:")
            .unwrap()
            .to_owned();

        let mut ok_resolver = StubResolver {
            calls: 0,
            response: Ok(doc_with_methods(
                &iss,
                serde_json::json!([{
                    "id": format!("{}#atproto", iss.as_str()),
                    "type": "Multikey",
                    "controller": iss.as_str(),
                    "publicKeyMultibase": multibase
                }]),
            )),
        };
        assert_eq!(resolve_signing_key(&iss, &mut ok_resolver).unwrap(), key);
        assert_eq!(ok_resolver.calls, 1);

        let mut missing_resolver = StubResolver {
            calls: 0,
            response: Ok(doc_with_methods(&iss, serde_json::json!([]))),
        };
        assert!(matches!(
            resolve_signing_key(&iss, &mut missing_resolver).unwrap_err(),
            ServiceAuthFailure::MissingSigningKey { .. }
        ));
        assert_eq!(missing_resolver.calls, 1);

        let mut other_key_only_resolver = StubResolver {
            calls: 0,
            response: Ok(doc_with_methods(
                &iss,
                serde_json::json!([{
                    "id": format!("{}#other", iss.as_str()),
                    "type": "Multikey",
                    "controller": iss.as_str(),
                    "publicKeyMultibase": multibase
                }]),
            )),
        };
        assert!(matches!(
            resolve_signing_key(&iss, &mut other_key_only_resolver).unwrap_err(),
            ServiceAuthFailure::MissingSigningKey { .. }
        ));
        assert_eq!(other_key_only_resolver.calls, 1);

        let mut unparseable_resolver = StubResolver {
            calls: 0,
            response: Ok(doc_with_methods(
                &iss,
                serde_json::json!([{
                    "id": format!("{}#atproto", iss.as_str()),
                    "type": "Multikey",
                    "controller": iss.as_str(),
                    "publicKeyMultibase": "zInvalidMultikey"
                }]),
            )),
        };
        let err = resolve_signing_key(&iss, &mut unparseable_resolver).unwrap_err();
        assert_eq!(unparseable_resolver.calls, 1);
        assert!(matches!(
            err,
            ServiceAuthFailure::SigningKeyUnparseable { .. }
        ));
        assert!(err
            .source()
            .and_then(|src| src.downcast_ref::<IdentityFailure>())
            .is_some());

        let mut mismatch_resolver = StubResolver {
            calls: 0,
            response: Ok(doc_with_methods(&other, serde_json::json!([]))),
        };
        assert!(matches!(
            resolve_signing_key(&iss, &mut mismatch_resolver).unwrap_err(),
            ServiceAuthFailure::DocumentDidMismatch { .. }
        ));
        assert_eq!(mismatch_resolver.calls, 1);

        let mut err_resolver = StubResolver {
            calls: 0,
            response: Err(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                "stub",
                iss.as_str(),
                "not found",
            )),
        };
        let err = resolve_signing_key(&iss, &mut err_resolver).unwrap_err();
        assert_eq!(err_resolver.calls, 1);
        assert!(matches!(
            err,
            ServiceAuthFailure::DidResolutionFailed { .. }
        ));
        assert!(err
            .source()
            .and_then(|src| src.downcast_ref::<IdentityFailure>())
            .is_some());
    }
}
