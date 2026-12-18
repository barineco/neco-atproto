//! Durable PDS event verification failures.

#[derive(Debug, Clone)]
pub enum PdsEventFailure {
    DecodeFailure,
    AuthenticationFailure,
    FutureCursor,
    RetentionExceeded,
    SourceGenerationMismatch,
    IncompleteProof {
        source: Option<std::sync::Arc<dyn std::error::Error + Send + Sync + 'static>>,
    },
    SourceChanged,
    CoverageMismatch,
    UnknownAccountStatus,
    DurabilityFailure,
    IdentityDigest(neco_sha2::Sha256Error),
    CidCompute(neco_atproto_repo::CidBridgeError),
    Clock(std::time::SystemTimeError),
}

impl core::fmt::Display for PdsEventFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for PdsEventFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IncompleteProof { source } => source.as_deref().map(|cause| cause as _),
            Self::IdentityDigest(cause) => Some(cause),
            Self::CidCompute(cause) => Some(cause),
            Self::Clock(cause) => Some(cause),
            _ => None,
        }
    }
}
