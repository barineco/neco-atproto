use neco_atproto_core::{Did, Handle};
use neco_atproto_xrpc::XrpcFailure;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityFailureKind {
    InvalidSyntax,
    UnsupportedMethod,
    ResolutionFailure,
    HandleNotFound,
    DidNotFound,
    DidDeactivated,
    HandleNotVerified,
    MalformedResponse,
    Network,
    Projection,
    Signature,
    Plc,
    DirectoryRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityHashFailure {
    Digest(neco_sha2::Sha256Error),
    Cid(neco_cid::CidError),
}

impl std::fmt::Display for IdentityHashFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Digest(cause) => write!(f, "SHA-256 digest failed: {cause}"),
            Self::Cid(cause) => write!(f, "CID computation failed: {cause}"),
        }
    }
}

impl std::error::Error for IdentityHashFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Digest(cause) => Some(cause),
            Self::Cid(cause) => Some(cause),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Witness {
    Did(Did),
    Handle(Handle),
    RejectedInput(String),
}

#[derive(Clone)]
pub struct IdentityFailure(Box<IdentityFailureDetail>);

#[derive(Clone)]
struct IdentityFailureDetail {
    kind: IdentityFailureKind,
    operation: String,
    origin: String,
    locator: String,
    condition: String,
    witness: Option<Witness>,
    cause: Option<Box<IdentityFailure>>,
    xrpc: Option<Box<XrpcFailure>>,
    raw: Option<Vec<u8>>,
    http: Option<neco_atproto_xrpc::transport::RawHttpResponse>,
    network_execution: Option<neco_atproto_xrpc::ExecutionFailure>,
    network_outcome: Option<neco_atproto_xrpc::transport::NetworkOutcome>,
    hash: Option<IdentityHashFailure>,
    source: Option<Arc<dyn std::error::Error + Send + Sync + 'static>>,
    contributing: Vec<IdentityFailure>,
}

impl IdentityFailure {
    pub fn new(
        kind: IdentityFailureKind,
        operation: impl Into<String>,
        origin: impl Into<String>,
        locator: impl Into<String>,
        condition: impl Into<String>,
    ) -> Self {
        Self(Box::new(IdentityFailureDetail {
            kind,
            operation: operation.into(),
            origin: origin.into(),
            locator: locator.into(),
            condition: condition.into(),
            witness: None,
            cause: None,
            xrpc: None,
            raw: None,
            http: None,
            network_execution: None,
            network_outcome: None,
            hash: None,
            source: None,
            contributing: Vec::new(),
        }))
    }
    pub fn with_cause(mut self, cause: Self) -> Self {
        self.0.cause = Some(Box::new(cause));
        self
    }
    pub fn with_xrpc(mut self, cause: XrpcFailure) -> Self {
        self.0.xrpc = Some(Box::new(cause));
        self
    }
    pub fn with_witness(mut self, witness: Witness) -> Self {
        self.0.witness = Some(witness);
        self
    }
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.0.source = Some(Arc::new(source));
        self
    }
    pub fn with_contributing(mut self, contributing: Vec<IdentityFailure>) -> Self {
        self.0.contributing = contributing;
        self
    }
    pub fn with_raw(mut self, raw: Vec<u8>) -> Self {
        self.0.raw = Some(raw);
        self
    }
    pub fn with_http(mut self, raw: neco_atproto_xrpc::transport::RawHttpResponse) -> Self {
        self.0.http = Some(raw);
        self
    }
    pub fn with_network_execution(mut self, cause: neco_atproto_xrpc::ExecutionFailure) -> Self {
        self.0.network_execution = Some(cause);
        self
    }
    pub fn with_network_outcome(
        mut self,
        cause: neco_atproto_xrpc::transport::NetworkOutcome,
    ) -> Self {
        self.0.network_outcome = Some(cause);
        self
    }
    pub fn with_hash(mut self, cause: IdentityHashFailure) -> Self {
        self.0.hash = Some(cause);
        self
    }
    pub fn http_observation(&self) -> Option<&neco_atproto_xrpc::transport::RawHttpResponse> {
        self.0.http.as_ref()
    }
    pub fn network_execution_cause(&self) -> Option<&neco_atproto_xrpc::ExecutionFailure> {
        self.0.network_execution.as_ref()
    }
    pub fn network_outcome_cause(&self) -> Option<&neco_atproto_xrpc::transport::NetworkOutcome> {
        self.0.network_outcome.as_ref()
    }
    pub fn hash_cause(&self) -> Option<&IdentityHashFailure> {
        self.0.hash.as_ref()
    }
    pub fn kind(&self) -> IdentityFailureKind {
        self.0.kind
    }
    pub fn operation(&self) -> &str {
        &self.0.operation
    }
    pub fn origin(&self) -> &str {
        &self.0.origin
    }
    pub fn locator(&self) -> &str {
        &self.0.locator
    }
    pub fn condition(&self) -> &str {
        &self.0.condition
    }
    pub fn witness(&self) -> Option<&Witness> {
        self.0.witness.as_ref()
    }
    pub fn contributing(&self) -> &[IdentityFailure] {
        &self.0.contributing
    }
    pub fn cause(&self) -> Option<&Self> {
        self.0.cause.as_deref()
    }
    pub fn xrpc_cause(&self) -> Option<&XrpcFailure> {
        self.0.xrpc.as_deref()
    }
    pub fn raw_observation(&self) -> Option<&[u8]> {
        self.0.raw.as_deref()
    }
}

impl std::fmt::Debug for IdentityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityFailure")
            .field("kind", &self.0.kind)
            .field("operation", &self.0.operation)
            .field("origin", &self.0.origin)
            .field("locator", &self.0.locator)
            .field("condition", &self.0.condition)
            .finish()
    }
}
impl std::fmt::Display for IdentityFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let description = match self.0.kind {
            IdentityFailureKind::InvalidSyntax => "identity syntax is invalid",
            IdentityFailureKind::UnsupportedMethod => "DID method is unsupported",
            IdentityFailureKind::ResolutionFailure => "identity could not be resolved",
            IdentityFailureKind::HandleNotFound => "handle was not found",
            IdentityFailureKind::DidNotFound => "DID was not found",
            IdentityFailureKind::DidDeactivated => "DID is deactivated",
            IdentityFailureKind::HandleNotVerified => "handle could not be verified",
            IdentityFailureKind::MalformedResponse => "identity response is malformed",
            IdentityFailureKind::Network => "identity network request failed",
            IdentityFailureKind::Projection => "identity document could not be projected",
            IdentityFailureKind::Signature => "identity signature could not be verified",
            IdentityFailureKind::Plc => "PLC operation failed",
            IdentityFailureKind::DirectoryRejected => "directory rejected the identity request",
        };
        write!(
            f,
            "{description}: {}: {} ( {} at {} )",
            self.0.locator, self.0.condition, self.0.operation, self.0.origin
        )
    }
}
impl std::error::Error for IdentityFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(cause) = self.cause() {
            Some(cause)
        } else if let Some(cause) = self.xrpc_cause() {
            Some(cause)
        } else if let Some(cause) = self.hash_cause() {
            Some(cause)
        } else {
            self.0
                .source
                .as_deref()
                .map(|cause| cause as &(dyn std::error::Error + 'static))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn display_explains_each_kind_and_preserves_failure_context() {
        let cases = [
            (
                IdentityFailureKind::InvalidSyntax,
                "identity syntax is invalid",
            ),
            (
                IdentityFailureKind::UnsupportedMethod,
                "DID method is unsupported",
            ),
            (
                IdentityFailureKind::ResolutionFailure,
                "identity could not be resolved",
            ),
            (IdentityFailureKind::HandleNotFound, "handle was not found"),
            (IdentityFailureKind::DidNotFound, "DID was not found"),
            (IdentityFailureKind::DidDeactivated, "DID is deactivated"),
            (
                IdentityFailureKind::HandleNotVerified,
                "handle could not be verified",
            ),
            (
                IdentityFailureKind::MalformedResponse,
                "identity response is malformed",
            ),
            (
                IdentityFailureKind::Network,
                "identity network request failed",
            ),
            (
                IdentityFailureKind::Projection,
                "identity document could not be projected",
            ),
            (
                IdentityFailureKind::Signature,
                "identity signature could not be verified",
            ),
            (IdentityFailureKind::Plc, "PLC operation failed"),
            (
                IdentityFailureKind::DirectoryRejected,
                "directory rejected the identity request",
            ),
        ];
        for (kind, description) in cases {
            for (operation, origin, locator, condition) in [
                (
                    "resolve_identity",
                    "https://example.test",
                    "account.test",
                    "identity was not established",
                ),
                (
                    "resolve_did",
                    "https://directory.test",
                    "did:plc:example",
                    "document was not returned",
                ),
            ] {
                let failure = IdentityFailure::new(kind, operation, origin, locator, condition);
                let message = failure.to_string();
                assert_eq!(
                    message,
                    format!("{description}: {locator}: {condition} ( {operation} at {origin} )")
                );
                for internal in [
                    "IdentityFailure",
                    "IdentityFailureKind",
                    "kind:",
                    &format!("{kind:?}"),
                ] {
                    assert!(!message.contains(internal), "{message}");
                }
            }
        }
    }

    #[test]
    fn source_returns_identity_cause_before_xrpc_cause() {
        let failure = IdentityFailure::new(
            IdentityFailureKind::HandleNotVerified,
            "resolve_identity",
            "https://example.test",
            "handle",
            "identity was not established",
        );
        assert!(failure.source().is_none());
        let xrpc = XrpcFailure::new(
            neco_atproto_xrpc::XrpcFailureKind::Transport,
            "resolve_handle",
            "https://example.test",
            "request failed",
        );
        let failure = failure.with_xrpc(xrpc.clone());
        assert_eq!(
            failure.source().unwrap().downcast_ref::<XrpcFailure>(),
            Some(&xrpc)
        );
        let cause = IdentityFailure::new(
            IdentityFailureKind::HandleNotFound,
            "resolve_handle",
            "https://example.test",
            "handle",
            "handle was not found",
        )
        .with_xrpc(xrpc.clone());
        let failure = failure.with_cause(cause);
        let source = failure.source().unwrap();
        let source_identity = source.downcast_ref::<IdentityFailure>().unwrap();
        assert_eq!(source_identity.kind(), IdentityFailureKind::HandleNotFound);
        assert_eq!(source_identity.operation(), "resolve_handle");
        assert_eq!(
            source.source().unwrap().downcast_ref::<XrpcFailure>(),
            Some(&xrpc)
        );
    }
}
