//! SHA-256 digests and content addresses computed by the PDS.

use neco_atproto_repo::CidBridgeError;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};
use neco_cid::{Base, Codec};
use neco_sha2::{Sha256, Sha256Error};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentHashFailure {
    Digest(Sha256Error),
    Cid(CidBridgeError),
}

impl std::fmt::Display for ContentHashFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Digest(cause) => write!(f, "SHA-256 digest failed: {cause}"),
            Self::Cid(cause) => write!(f, "CID computation failed: {cause}"),
        }
    }
}

impl std::error::Error for ContentHashFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Digest(cause) => Some(cause),
            Self::Cid(cause) => Some(cause),
        }
    }
}

pub(crate) fn internal(
    condition: &'static str,
) -> impl FnOnce(ContentHashFailure) -> PdsContextError {
    move |cause| {
        PdsContextError::Internal(ServerFailure::new("internal", condition).with_source(cause))
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> Result<String, ContentHashFailure> {
    let digest = Sha256::digest(bytes).map_err(ContentHashFailure::Digest)?;
    Ok(crate::core::hex_lower(&digest))
}

pub(crate) fn cid_multibase(codec: Codec, bytes: &[u8]) -> Result<String, ContentHashFailure> {
    let cid = neco_atproto_repo::cid_bridge::compute_cid(codec, bytes)
        .map_err(ContentHashFailure::Cid)?;
    Ok(cid.to_multibase(Base::Base32Lower))
}
