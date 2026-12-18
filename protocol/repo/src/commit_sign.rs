//! Commit signing helpers.

use crate::blockstore::BlockStore;
use crate::cid_bridge::{binary_cid_to_core, compute_cid, CidBridgeError};
use crate::commit_data::{
    encode_signed_commit, encode_unsigned_commit_data, CommitData, CommitEncodeError,
    UnsignedCommitData,
};
use core::fmt;
use neco_atproto_core::{Cid, Did, Tid};
use neco_atproto_identity::EcdsaSignature;
use neco_cid::Codec;
use neco_sha2::{Sha256, Sha256Error};

#[derive(Debug)]
pub enum CommitSignError {
    EncodeFailed,
    SignFailed {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    StoreFailed,
    InvalidCid(CidBridgeError),
    Prehash(Sha256Error),
    Encode(CommitEncodeError),
    Store {
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    K256(neco_secp::SecpError),
    P256(neco_p256::P256Error),
}

impl CommitSignError {
    pub fn sign_failed() -> Self {
        Self::SignFailed { source: None }
    }

    pub fn sign_failed_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::SignFailed {
            source: Some(Box::new(source)),
        }
    }
}

impl PartialEq for CommitSignError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::EncodeFailed, Self::EncodeFailed) => true,
            (Self::SignFailed { source: left }, Self::SignFailed { source: right }) => {
                left.is_some() == right.is_some()
            }
            (Self::StoreFailed, Self::StoreFailed) => true,
            (Self::InvalidCid(left), Self::InvalidCid(right)) => left == right,
            (Self::Prehash(left), Self::Prehash(right)) => left == right,
            (Self::Encode(left), Self::Encode(right)) => left == right,
            (
                Self::Store {
                    cid: left_cid,
                    cause: left_cause,
                },
                Self::Store {
                    cid: right_cid,
                    cause: right_cause,
                },
            ) => left_cid == right_cid && left_cause == right_cause,
            (Self::K256(left), Self::K256(right)) => left == right,
            (Self::P256(left), Self::P256(right)) => left == right,
            _ => false,
        }
    }
}

impl Eq for CommitSignError {}

impl fmt::Display for CommitSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodeFailed => f.write_str("failed to encode commit"),
            Self::SignFailed {
                source: Some(source),
            } => {
                write!(f, "failed to sign commit: {source}")
            }
            Self::SignFailed { source: None } => f.write_str("failed to sign commit"),
            Self::StoreFailed => f.write_str("failed to store commit block"),
            Self::InvalidCid(error) => write!(f, "invalid CID: {error}"),
            Self::Prehash(cause) => write!(f, "sign commit prehash: {cause}"),
            Self::Encode(cause) => write!(f, "sign commit encoding: {cause}"),
            Self::Store { cid, cause } => write!(f, "sign commit write {}: {cause}", cid.as_str()),
            Self::K256(cause) => write!(f, "K256 signing: {cause}"),
            Self::P256(cause) => write!(f, "P256 signing: {cause}"),
        }
    }
}

impl std::error::Error for CommitSignError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SignFailed { source } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::InvalidCid(cause) => Some(cause),
            Self::Prehash(cause) => Some(cause),
            Self::Encode(cause) => Some(cause),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            Self::K256(cause) => Some(cause),
            Self::P256(cause) => Some(cause),
            _ => None,
        }
    }
}

pub trait CommitSigner {
    fn sign(&self, unsigned_commit: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError>;

    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUnsignedCommit {
    did: Did,
    rev: Tid,
    data: Cid,
    prev: Option<Cid>,
    bytes: Vec<u8>,
}

impl VerifiedUnsignedCommit {
    pub fn new(commit: &UnsignedCommitData) -> Result<Self, CommitSignError> {
        let bytes = encode_unsigned_commit_data(commit).map_err(CommitSignError::Encode)?;
        Ok(Self {
            did: commit.did().clone(),
            rev: commit.rev().clone(),
            data: commit.data().clone(),
            prev: commit.prev().cloned(),
            bytes,
        })
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn rev(&self) -> &Tid {
        &self.rev
    }

    pub fn data(&self) -> &Cid {
        &self.data
    }

    pub fn prev(&self) -> Option<&Cid> {
        self.prev.as_ref()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn prehash(&self) -> Result<[u8; 32], Sha256Error> {
        Sha256::digest(&self.bytes)
    }
}

#[derive(Debug, Clone)]
pub struct SecpCommitSigner {
    secret_key: neco_secp::SecretKey,
}

impl SecpCommitSigner {
    pub fn new(secret_key: neco_secp::SecretKey) -> Self {
        Self { secret_key }
    }

    pub fn public_key(&self) -> Result<neco_secp::PublicKey, CommitSignError> {
        self.secret_key.public_key().map_err(CommitSignError::K256)
    }

    pub fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.secret_key
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(CommitSignError::K256)
    }
}

impl CommitSigner for SecpCommitSigner {
    fn sign(&self, unsigned_commit: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        self.sign_prehash(
            unsigned_commit
                .prehash()
                .map_err(CommitSignError::Prehash)?,
        )
    }

    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        SecpCommitSigner::sign_prehash(self, prehash)
    }
}

#[derive(Debug, Clone)]
pub struct P256CommitSigner {
    secret_key: neco_p256::SecretKey,
}
impl P256CommitSigner {
    pub fn new(secret_key: neco_p256::SecretKey) -> Self {
        Self { secret_key }
    }
    pub fn public_key(&self) -> Result<neco_p256::PublicKey, CommitSignError> {
        self.secret_key.public_key().map_err(CommitSignError::P256)
    }
}
impl CommitSigner for P256CommitSigner {
    fn sign(&self, commit: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
        self.sign_prehash(commit.prehash().map_err(CommitSignError::Prehash)?)
    }
    fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        self.secret_key
            .sign_ecdsa_prehash(prehash)
            .map(|signature| signature.to_bytes())
            .map_err(CommitSignError::P256)
    }
}

pub fn sign_commit<S: BlockStore>(
    signer: &dyn CommitSigner,
    commit: &UnsignedCommitData,
    store: &mut S,
) -> Result<(CommitData, Cid), CommitSignError> {
    let unsigned_commit = VerifiedUnsignedCommit::new(commit)?;
    let signature = signer.sign(&unsigned_commit)?;
    let signed_commit = commit.with_sig(EcdsaSignature::from_array(signature));
    let signed_bytes = encode_signed_commit(&signed_commit).map_err(CommitSignError::Encode)?;
    let binary = compute_cid(Codec::DagCbor, &signed_bytes).map_err(CommitSignError::InvalidCid)?;
    let cid = binary_cid_to_core(&binary).map_err(CommitSignError::InvalidCid)?;

    store
        .write_block(cid.clone(), signed_bytes)
        .map_err(|cause| CommitSignError::Store {
            cid: cid.clone(),
            cause: Box::new(cause),
        })?;

    Ok((signed_commit, cid))
}

#[cfg(test)]
mod tests {
    use super::{sign_commit, SecpCommitSigner};
    use crate::blockstore::{BlockStore, MemoryBlockStore};
    use crate::commit_data::{CommitData, UnsignedCommitData};
    use crate::commit_verify::{verify_commit_signature, SigningKey};
    use neco_atproto_core::Cid;
    use neco_atproto_identity::KeyAlgorithm;
    use neco_cid::{Base, Codec};

    fn raw_cid(seed: &[u8]) -> Cid {
        Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, seed)
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("valid cid")
    }

    #[test]
    fn sign_commit_roundtrips_with_verify() {
        let secret = neco_secp::SecretKey::from_bytes([7; 32]).expect("secret");
        let signer = SecpCommitSigner::new(secret);
        let public = signer.public_key().expect("public");
        let commit = UnsignedCommitData::new(
            "did:plc:alice123".into(),
            "3k7c4o5j7z2ab".into(),
            raw_cid(b"commit-sign-data"),
            Some(raw_cid(b"commit-sign-prev")),
        )
        .expect("valid commit");
        let mut store = MemoryBlockStore::new();

        let (signed_commit, commit_cid) = sign_commit(&signer, &commit, &mut store).expect("sign");
        let stored = store
            .read_block(&commit_cid)
            .expect("read block")
            .expect("stored commit");
        let decoded = CommitData::decode(&stored).expect("decode");

        assert_eq!(decoded, signed_commit);
        let key = SigningKey::new(KeyAlgorithm::Secp256k1, &public.to_sec1_bytes()).expect("key");
        verify_commit_signature(&signed_commit, &key).expect("verify");
    }
}
