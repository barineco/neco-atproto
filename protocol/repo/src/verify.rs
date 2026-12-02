use crate::blockstore::BlockStore;
use crate::car::CarArchive;
use crate::commit::{CommitReference, CommitReferenceError};
use crate::commit_verify::SigningKey;
use neco_atproto_core::{Cid, Did, Tid};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitProof {
    reference: CommitReference,
}
impl CommitProof {
    pub fn repo(&self) -> &Did {
        self.reference.repo()
    }
    pub fn rev(&self) -> &Tid {
        self.reference.rev()
    }
    pub fn data(&self) -> &Cid {
        self.reference.data()
    }
    pub fn reference(&self) -> &CommitReference {
        &self.reference
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    MissingCommitBlock(Cid),
    RootMismatch {
        expected: Cid,
        actual: Option<Cid>,
    },
    Identity(CommitReferenceError),
    Store {
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    SignedBytesMismatch(Cid),
}

pub fn verify_commit_reference(
    reference: &CommitReference,
    archive: &CarArchive,
    key: &SigningKey,
) -> Result<CommitProof, VerifyError> {
    if archive.roots().first() != Some(reference.cid()) {
        return Err(VerifyError::RootMismatch {
            expected: reference.cid().clone(),
            actual: archive.roots().first().cloned(),
        });
    }
    let bytes = archive
        .blockstore()
        .read_block(reference.cid())
        .map_err(|cause| VerifyError::Store {
            cid: reference.cid().clone(),
            cause: Box::new(cause),
        })?
        .ok_or_else(|| VerifyError::MissingCommitBlock(reference.cid().clone()))?;
    let verified = CommitReference::from_signed_bytes(reference.cid().clone(), &bytes, key)
        .map_err(VerifyError::Identity)?;
    if verified.signed_bytes() != reference.signed_bytes() {
        return Err(VerifyError::SignedBytesMismatch(reference.cid().clone()));
    }
    Ok(CommitProof {
        reference: verified,
    })
}
