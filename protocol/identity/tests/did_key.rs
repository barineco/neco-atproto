use neco_atproto_identity::did_key::{parse_did_key, KeyAlgorithm};
use neco_atproto_identity::IdentityFailureKind;

#[test]
fn parse_real_secp256k1_did_key() {
    let parsed =
        parse_did_key("did:key:zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ").unwrap();

    assert_eq!(parsed.algorithm(), KeyAlgorithm::Secp256k1);
    assert_eq!(parsed.compressed_public_key().len(), 33);
    assert!(matches!(parsed.compressed_public_key()[0], 0x02 | 0x03));
}

#[test]
fn parse_p256_did_key_returns_p256_algorithm() {
    let parsed =
        parse_did_key("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169").unwrap();

    assert_eq!(parsed.algorithm(), KeyAlgorithm::P256);
    assert_eq!(parsed.compressed_public_key().len(), 33);
}

#[test]
fn parse_invalid_did_key() {
    let error = parse_did_key("did:key:not-a-real-key").unwrap_err();

    assert_eq!(error.kind(), IdentityFailureKind::InvalidSyntax);
    assert_eq!(error.witness(), Some("did:key:not-a-real-key"));
}

#[test]
fn w3c_p256_did_key_verifies_fixed_raw_signature() {
    let parsed =
        parse_did_key("did:key:zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo").unwrap();
    let public_key = neco_p256::PublicKey::from_sec1_bytes(parsed.compressed_public_key()).unwrap();
    let message = [
        0xa1, 0x65, b'h', b'e', b'l', b'l', b'o', 0x65, b'w', b'o', b'r', b'l', b'd',
    ];
    let prehash: [u8; 32] = neco_sha2::Sha256::digest(&message).expect("SHA-256");
    let signature = neco_p256::EcdsaSignature::from_bytes([
        0xda, 0xf6, 0x4d, 0xb0, 0x6d, 0xd4, 0x2a, 0xfb, 0xce, 0xfc, 0x20, 0xe5, 0xad, 0xdb, 0xf2,
        0x65, 0x12, 0x12, 0x38, 0x5c, 0xa5, 0x8a, 0x70, 0x61, 0xd0, 0x9b, 0xa9, 0x73, 0xa2, 0x9c,
        0x5a, 0x82, 0x56, 0x13, 0x11, 0xe9, 0xb4, 0x27, 0xdd, 0xb8, 0xf9, 0x5e, 0x0d, 0xb1, 0xb7,
        0xae, 0x4a, 0x37, 0x61, 0x99, 0xe7, 0xf4, 0xbc, 0x34, 0x22, 0x3a, 0x62, 0xc5, 0x59, 0x9e,
        0xc4, 0x90, 0xde, 0x82,
    ]);
    assert_eq!(parsed.algorithm(), KeyAlgorithm::P256);
    public_key
        .verify_ecdsa_prehash(prehash, &signature)
        .unwrap();
}
