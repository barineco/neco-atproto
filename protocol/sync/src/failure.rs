//! Durable PDS event verification failures.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdsEventFailure {
    DecodeFailure,
    AuthenticationFailure,
    FutureCursor,
    RetentionExceeded,
    SourceGenerationMismatch,
    IncompleteProof,
    SourceChanged,
    CoverageMismatch,
    UnknownAccountStatus,
    DurabilityFailure,
    IdentityDigest(neco_sha2::Sha256Error),
    CidCompute(neco_atproto_repo::CidBridgeError),
}

impl core::fmt::Display for PdsEventFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PdsEventFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IdentityDigest(cause) => Some(cause),
            Self::CidCompute(cause) => Some(cause),
            _ => None,
        }
    }
}
