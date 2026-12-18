use crate::cid_bridge::CidBridgeError;
use crate::commit_data::{encode_unsigned_commit, CommitData, CommitEncodeError};
use core::fmt;
use neco_atproto_identity::{
    DidKeyVerifyFailure, IdentityFailure, KeyAlgorithm, ParsedDidKey, SRule,
};
use neco_sha2::{Sha256, Sha256Error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey(ParsedDidKey);

impl SigningKey {
    pub fn new(algorithm: KeyAlgorithm, key: &[u8; 33]) -> Result<Self, IdentityFailure> {
        ParsedDidKey::new(algorithm, key).map(Self)
    }

    pub fn algorithm(&self) -> KeyAlgorithm {
        self.0.algorithm()
    }
}

#[derive(Debug, Clone)]
pub enum CommitVerifyError {
    Verification(DidKeyVerifyFailure),
    Key(IdentityFailure),
    CidBridge(CidBridgeError),
    PrehashBackend(Sha256Error),
    EncodeFailed,
    Encode(CommitEncodeError),
}

impl fmt::Display for CommitVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verification(cause) => write!(f, "commit signature verification failed: {cause}"),
            Self::Key(cause) => write!(f, "invalid signing key: {cause}"),
            Self::CidBridge(error) => write!(f, "CID bridge error: {error}"),
            Self::PrehashBackend(cause) => write!(f, "verify commit prehash: {cause}"),
            Self::EncodeFailed => f.write_str("failed to encode unsigned commit"),
            Self::Encode(cause) => write!(f, "verify commit encoding: {cause}"),
        }
    }
}

impl std::error::Error for CommitVerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Verification(cause) => Some(cause),
            Self::Key(cause) => Some(cause),
            Self::CidBridge(cause) => Some(cause),
            Self::PrehashBackend(cause) => Some(cause),
            Self::Encode(cause) => Some(cause),
            Self::EncodeFailed => None,
        }
    }
}

pub fn verify_commit_signature(
    commit: &CommitData,
    key: &SigningKey,
) -> Result<(), CommitVerifyError> {
    let unsigned_bytes = encode_unsigned_commit(commit).map_err(CommitVerifyError::Encode)?;
    let digest: [u8; 32] =
        Sha256::digest(&unsigned_bytes).map_err(CommitVerifyError::PrehashBackend)?;

    key.0
        .verify_prehash(&digest, commit.sig(), SRule::LowSRequired)
        .map_err(CommitVerifyError::Verification)
}

#[cfg(test)]
mod tests {
    use super::{CommitVerifyError, SigningKey};
    use crate::commit_data::{encode_unsigned_commit, CommitData};
    use neco_atproto_identity::{
        DidKeyVerifyFailure, IdentityFailure, IdentityFailureKind, KeyAlgorithm,
    };
    use neco_cbor::{encode_dag, CborValue};
    use neco_cid::{Base, Codec};
    use neco_sha2::Sha256Error;
    use std::error::Error;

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

    fn decode_commit(sig: Vec<u8>) -> CommitData {
        let data = valid_cid(b"unit-data");
        let prev = valid_cid(b"unit-prev");
        let bytes = encode_dag(&CborValue::Map(vec![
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
            (CborValue::Text("sig".into()), CborValue::Bytes(sig)),
            (CborValue::Text("version".into()), CborValue::Unsigned(3)),
        ]))
        .expect("commit bytes");
        CommitData::decode(&bytes).expect("decode")
    }

    #[test]
    fn unsigned_commit_encoding_omits_sig_field() {
        let commit = decode_commit(vec![1; 64]);
        let bytes = encode_unsigned_commit(&commit).expect("unsigned bytes");

        assert!(!bytes.windows(3).any(|window| window == b"sig"));
    }

    #[test]
    fn commit_tamper_maps_to_verification() {
        let secret = neco_secp::SecretKey::from_bytes([7; 32]).expect("secret");
        let pub_bytes = secret.public_key().expect("public").to_sec1_bytes();
        let key = SigningKey::new(KeyAlgorithm::Secp256k1, &pub_bytes).expect("signing key");
        let commit = decode_commit(vec![1; 64]);
        let unsigned_bytes = encode_unsigned_commit(&commit).expect("unsigned bytes");
        let digest = neco_sha2::Sha256::digest(&unsigned_bytes).expect("digest");
        let mut sig = secret.sign_ecdsa_prehash(digest).expect("sign").to_bytes();
        sig[0] ^= 0xff;
        let tampered = decode_commit(sig.to_vec());

        let err = super::verify_commit_signature(&tampered, &key).expect_err("tampered must fail");
        assert!(matches!(
            err,
            CommitVerifyError::Verification(DidKeyVerifyFailure::SignatureMismatch {
                algorithm: KeyAlgorithm::Secp256k1
            })
        ));
    }

    #[test]
    fn commit_verify_error_preserves_sources() {
        let prehash_err = CommitVerifyError::PrehashBackend(Sha256Error::MessageTooLong {
            processed: 0,
            appended: 1,
            maximum: 0,
        });
        assert!(prehash_err
            .source()
            .and_then(|e| e.downcast_ref::<Sha256Error>())
            .is_some());

        let key_err = CommitVerifyError::Key(IdentityFailure::new(
            IdentityFailureKind::InvalidSyntax,
            "construct_public_key",
            "test",
            "curve point",
            "invalid point",
        ));
        assert!(key_err
            .source()
            .and_then(|e| e.downcast_ref::<IdentityFailure>())
            .is_some());
    }
}
