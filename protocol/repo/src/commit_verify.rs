use crate::cid_bridge::CidBridgeError;
use crate::commit_data::{encode_unsigned_commit, CommitData, CommitEncodeError};
use core::fmt;
use neco_sha2::{Sha256, Sha256Error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningKey {
    K256(neco_secp::PublicKey),
    P256(neco_p256::PublicKey),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitVerifyError {
    InvalidSignatureLength,
    SignatureMismatch,
    K256Error(neco_secp::SecpError),
    P256Error(neco_p256::P256Error),
    CidBridge(CidBridgeError),
    Prehash(Sha256Error),
    EncodeFailed,
    Encode(CommitEncodeError),
}

impl fmt::Display for CommitVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSignatureLength => f.write_str("invalid signature length"),
            Self::SignatureMismatch => f.write_str("signature mismatch"),
            Self::K256Error(error) => write!(f, "k256 verify error: {error}"),
            Self::P256Error(error) => write!(f, "p256 verify error: {error}"),
            Self::CidBridge(error) => write!(f, "CID bridge error: {error}"),
            Self::Prehash(cause) => write!(f, "verify commit prehash: {cause}"),
            Self::EncodeFailed => f.write_str("failed to encode unsigned commit"),
            Self::Encode(cause) => write!(f, "verify commit encoding: {cause}"),
        }
    }
}

impl std::error::Error for CommitVerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::K256Error(cause) => Some(cause),
            Self::P256Error(cause) => Some(cause),
            Self::CidBridge(cause) => Some(cause),
            Self::Prehash(cause) => Some(cause),
            Self::Encode(cause) => Some(cause),
            _ => None,
        }
    }
}

pub fn verify_commit_signature(
    commit: &CommitData,
    key: &SigningKey,
) -> Result<(), CommitVerifyError> {
    let sig_bytes: [u8; 64] = commit
        .sig()
        .try_into()
        .map_err(|_| CommitVerifyError::InvalidSignatureLength)?;
    let unsigned_bytes = encode_unsigned_commit(commit)?;
    let digest: [u8; 32] = Sha256::digest(&unsigned_bytes).map_err(CommitVerifyError::Prehash)?;

    match key {
        SigningKey::K256(public_key) => {
            let signature = neco_secp::EcdsaSignature::from_bytes(sig_bytes);
            public_key
                .verify_ecdsa_prehash(digest, &signature)
                .map_err(map_k256_verify_error)
        }
        SigningKey::P256(public_key) => {
            let signature = neco_p256::EcdsaSignature::from_bytes(sig_bytes);
            public_key
                .verify_ecdsa_prehash(digest, &signature)
                .map_err(map_p256_verify_error)
        }
    }
}

fn map_k256_verify_error(error: neco_secp::SecpError) -> CommitVerifyError {
    match error {
        neco_secp::SecpError::InvalidSignature => CommitVerifyError::SignatureMismatch,
        other => CommitVerifyError::K256Error(other),
    }
}

fn map_p256_verify_error(error: neco_p256::P256Error) -> CommitVerifyError {
    match error {
        neco_p256::P256Error::InvalidSignature => CommitVerifyError::SignatureMismatch,
        other => CommitVerifyError::P256Error(other),
    }
}

impl From<CommitEncodeError> for CommitVerifyError {
    fn from(value: CommitEncodeError) -> Self {
        Self::Encode(value)
    }
}

#[cfg(test)]
mod tests {
    use super::CommitVerifyError;
    use crate::commit_data::{encode_unsigned_commit, CommitData};
    use neco_cbor::{encode_dag, CborValue};
    use neco_cid::{Base, Codec};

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
    fn verify_rejects_non_64_byte_signature() {
        let commit = decode_commit(vec![1; 64]).with_sig(vec![1, 2, 3]);

        let error = super::verify_commit_signature(
            &commit,
            &super::SigningKey::K256(
                neco_secp::SecretKey::from_bytes([7; 32])
                    .expect("secret")
                    .public_key()
                    .expect("public"),
            ),
        )
        .expect_err("must reject invalid signature length");

        assert_eq!(error, CommitVerifyError::InvalidSignatureLength);
    }
}
