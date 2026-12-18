use neco_atproto_identity::{DidKeyVerifyFailure, KeyAlgorithm};
use neco_atproto_repo::commit_data::CommitData;
use neco_atproto_repo::commit_verify::{verify_commit_signature, CommitVerifyError, SigningKey};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};
use neco_sha2::Sha256;

fn valid_cid(seed: &[u8]) -> String {
    neco_cid::Cid::compute(Codec::DagCbor, seed)
        .expect("CID")
        .to_multibase(Base::Base32Lower)
}

fn cid_link(cid: &str) -> CborValue {
    let binary = neco_cid::Cid::from_multibase(cid).expect("cid").to_bytes();
    let mut payload = vec![0];
    payload.extend_from_slice(&binary);
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}

fn unsigned_commit_value() -> CborValue {
    let data = valid_cid(b"commit-verify-data");
    let prev = valid_cid(b"commit-verify-prev");

    CborValue::Map(vec![
        (CborValue::Text("data".into()), cid_link(&data)),
        (
            CborValue::Text("did".into()),
            CborValue::Text("did:plc:alice123".into()),
        ),
        (CborValue::Text("prev".into()), cid_link(&prev)),
        (
            CborValue::Text("rev".into()),
            CborValue::Text("3k7c4o5j7z2ab".into()),
        ),
        (CborValue::Text("version".into()), CborValue::Unsigned(3)),
    ])
}

fn signed_commit_bytes(signature: &[u8]) -> Vec<u8> {
    let mut entries = match unsigned_commit_value() {
        CborValue::Map(entries) => entries,
        _ => unreachable!("unsigned commit must be a map"),
    };
    entries.push((
        CborValue::Text("sig".into()),
        CborValue::Bytes(signature.to_vec()),
    ));
    encode_dag(&CborValue::Map(entries)).expect("signed commit bytes")
}

fn unsigned_commit_bytes() -> Vec<u8> {
    encode_dag(&unsigned_commit_value()).expect("unsigned commit bytes")
}

fn decode_signed_commit(signature: &[u8]) -> CommitData {
    CommitData::decode(&signed_commit_bytes(signature)).expect("decode commit")
}

#[test]
fn commit_verify_k256_roundtrip() {
    let secret = neco_secp::SecretKey::generate().expect("secret");
    let public = secret.public_key().expect("public");
    let unsigned_bytes = unsigned_commit_bytes();
    let digest = Sha256::digest(&unsigned_bytes).expect("SHA-256");
    let signature = secret.sign_ecdsa_prehash(digest).expect("sign");
    let commit = decode_signed_commit(&signature.to_bytes());

    let key = SigningKey::new(KeyAlgorithm::Secp256k1, &public.to_sec1_bytes()).unwrap();
    verify_commit_signature(&commit, &key).expect("verify");
}

#[test]
fn commit_verify_p256_roundtrip() {
    let secret = neco_p256::SecretKey::generate().expect("secret");
    let public = secret.public_key().expect("public");
    let unsigned_bytes = unsigned_commit_bytes();
    let digest = Sha256::digest(&unsigned_bytes).expect("SHA-256");
    let signature = secret.sign_ecdsa_prehash(digest).expect("sign");
    let commit = decode_signed_commit(&signature.to_bytes());

    let key = SigningKey::new(KeyAlgorithm::P256, &public.to_sec1_bytes()).unwrap();
    verify_commit_signature(&commit, &key).expect("verify");
}

#[test]
fn commit_verify_rejects_invalid_signature() {
    let secret = neco_secp::SecretKey::generate().expect("secret");
    let public = secret.public_key().expect("public");
    let unsigned_bytes = unsigned_commit_bytes();
    let digest = Sha256::digest(&unsigned_bytes).expect("SHA-256");
    let mut signature = secret.sign_ecdsa_prehash(digest).expect("sign").to_bytes();
    signature[10] ^= 0x01;
    let commit = decode_signed_commit(&signature);

    let key = SigningKey::new(KeyAlgorithm::Secp256k1, &public.to_sec1_bytes()).unwrap();
    let error = verify_commit_signature(&commit, &key).expect_err("invalid");

    assert!(matches!(
        error,
        CommitVerifyError::Verification(DidKeyVerifyFailure::SignatureMismatch {
            algorithm: KeyAlgorithm::Secp256k1
        })
    ));
}

#[test]
fn commit_verify_unsigned_bytes_match_expected_dag_cbor() {
    let unsigned_bytes = unsigned_commit_bytes();

    assert!(!unsigned_bytes.windows(3).any(|window| window == b"sig"));

    let decoded = neco_cbor::decode_dag(&unsigned_bytes).expect("decode unsigned commit");
    assert!(decoded.get("data").is_some(), "missing data field");
    assert!(decoded.get("did").is_some(), "missing did field");
    assert!(decoded.get("prev").is_some(), "missing prev field");
    assert!(decoded.get("rev").is_some(), "missing rev field");
    assert!(decoded.get("version").is_some(), "missing version field");
    assert!(decoded.get("sig").is_none(), "sig field must be absent");
}
