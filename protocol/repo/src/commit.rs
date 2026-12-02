use crate::cid_bridge::{repository_cid, verify_block, CidBridgeError};
use crate::commit_data::{CommitData, CommitDecodeError};
use crate::commit_verify::{verify_commit_signature, CommitVerifyError, SigningKey};
use neco_atproto_core::{Cid, Did, Tid};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReference {
    commit: CommitData,
    cid: Cid,
    signed_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitReferenceError {
    Cid(CidBridgeError),
    Decode(Box<CommitDecodeError>),
    Signature(CommitVerifyError),
}

impl CommitReference {
    pub fn from_signed_bytes(
        cid: Cid,
        bytes: &[u8],
        key: &SigningKey,
    ) -> Result<Self, CommitReferenceError> {
        repository_cid(&cid).map_err(CommitReferenceError::Cid)?;
        verify_block(&cid, bytes).map_err(CommitReferenceError::Cid)?;
        let commit = CommitData::decode(bytes)
            .map_err(|cause| CommitReferenceError::Decode(Box::new(cause)))?;
        verify_commit_signature(&commit, key).map_err(CommitReferenceError::Signature)?;
        Ok(Self {
            commit,
            cid,
            signed_bytes: bytes.to_vec(),
        })
    }
    pub fn repo(&self) -> &Did {
        self.commit.did()
    }
    pub fn rev(&self) -> &Tid {
        self.commit.rev()
    }
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn data(&self) -> &Cid {
        self.commit.data()
    }
    pub fn signed_bytes(&self) -> &[u8] {
        &self.signed_bytes
    }
}

impl std::fmt::Display for CommitReferenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verify signed commit identity: {self:?}")
    }
}
impl std::error::Error for CommitReferenceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Cid(cause) => Some(cause),
            Self::Decode(cause) => Some(cause.as_ref()),
            Self::Signature(cause) => Some(cause),
        }
    }
}
