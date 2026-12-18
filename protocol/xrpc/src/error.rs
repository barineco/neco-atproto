//! Owned XRPC failures and their private wire observations.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrpcFailureKind {
    Input,
    Encode,
    Decode,
    Remote,
    Http,
    Transport,
}

#[derive(Clone, PartialEq, Eq)]
pub struct XrpcFailure(Box<XrpcFailureDetail>);

#[derive(Clone, PartialEq, Eq)]
struct XrpcFailureDetail {
    kind: XrpcFailureKind,
    operation: String,
    origin: String,
    condition: String,
    locator: String,
    witness: Option<String>,
    codec_cause: Option<String>,
    response: Option<crate::transport::RawHttpResponse>,
    remote_error: Option<(String, Option<String>)>,
    lower: Option<Box<crate::network::ExecutionFailure>>,
    outcome: Option<Box<necoherence::network_effect::NetworkOutcome>>,
    source: Option<XrpcSource>,
}

#[derive(Clone, PartialEq, Eq)]
enum XrpcSource {
    UrlParse(url::ParseError),
}

impl XrpcFailure {
    pub fn new(
        kind: XrpcFailureKind,
        operation: impl Into<String>,
        origin: impl Into<String>,
        condition: impl Into<String>,
    ) -> Self {
        Self(Box::new(XrpcFailureDetail {
            kind,
            operation: operation.into(),
            origin: origin.into(),
            condition: condition.into(),
            locator: String::new(),
            witness: None,
            codec_cause: None,
            response: None,
            remote_error: None,
            lower: None,
            outcome: None,
            source: None,
        }))
    }
    pub fn at(mut self, locator: impl Into<String>) -> Self {
        self.0.locator = locator.into();
        self
    }
    pub fn with_witness(mut self, witness: impl Into<String>) -> Self {
        self.0.witness = Some(witness.into());
        self
    }
    pub fn with_codec_cause(mut self, cause: impl Into<String>) -> Self {
        self.0.codec_cause = Some(cause.into());
        self
    }
    pub fn locator(&self) -> &str {
        &self.0.locator
    }
    pub fn witness(&self) -> Option<&str> {
        self.0.witness.as_deref()
    }
    pub fn codec_cause(&self) -> Option<&str> {
        self.0.codec_cause.as_deref()
    }
    pub(crate) fn observed(mut self, response: crate::transport::RawHttpResponse) -> Self {
        self.0.response = Some(response);
        self
    }
    pub(crate) fn remote(mut self, error: String, message: Option<String>) -> Self {
        self.0.remote_error = Some((error, message));
        self
    }
    pub(crate) fn lower(mut self, lower: crate::network::ExecutionFailure) -> Self {
        self.0.lower = Some(Box::new(lower));
        self
    }
    pub(crate) fn outcome(mut self, outcome: necoherence::network_effect::NetworkOutcome) -> Self {
        self.0.outcome = Some(Box::new(outcome));
        self
    }
    pub(crate) fn with_url_parse_error(mut self, error: url::ParseError) -> Self {
        self.0.source = Some(XrpcSource::UrlParse(error));
        self
    }
    pub fn kind(&self) -> XrpcFailureKind {
        self.0.kind
    }
    pub fn operation(&self) -> &str {
        &self.0.operation
    }
    pub fn origin(&self) -> &str {
        &self.0.origin
    }
    pub fn condition(&self) -> &str {
        &self.0.condition
    }
    pub fn response_observation(&self) -> Option<&crate::transport::RawHttpResponse> {
        self.0.response.as_ref()
    }
    pub fn remote_error(&self) -> Option<(&str, Option<&str>)> {
        self.0
            .remote_error
            .as_ref()
            .map(|(a, b)| (a.as_str(), b.as_deref()))
    }
    pub fn lower_cause(&self) -> Option<&crate::network::ExecutionFailure> {
        self.0.lower.as_deref()
    }
    pub fn network_outcome(&self) -> Option<&necoherence::network_effect::NetworkOutcome> {
        self.0.outcome.as_deref()
    }
}

impl std::fmt::Debug for XrpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrpcFailure")
            .field("operation", &self.0.operation)
            .field("origin", &self.0.origin)
            .field("status", &self.0.response.as_ref().map(|r| &r.status))
            .field(
                "header_names",
                &self
                    .0
                    .response
                    .as_ref()
                    .map(|r| r.headers.iter().map(|h| &h.name).collect::<Vec<_>>()),
            )
            .field(
                "body_length",
                &self.0.response.as_ref().map(|r| r.body.len()),
            )
            .field("condition", &self.0.condition)
            .finish()
    }
}

impl std::fmt::Display for XrpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}

impl std::error::Error for XrpcFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(lower) = self.0.lower.as_deref() {
            return Some(lower);
        }
        match self.0.source.as_ref() {
            Some(XrpcSource::UrlParse(error)) => Some(error),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ExecutionFailure;
    use neco_sha2::Sha256Error;
    use std::error::Error;

    #[test]
    fn xrpc_failure_source_chains_through_execution_failure_to_root_cause() {
        let root = Sha256Error::MessageTooLong {
            processed: 0,
            appended: 1,
            maximum: 0,
        };
        let failure = XrpcFailure::new(
            XrpcFailureKind::Transport,
            "com.atproto.server.getSession",
            "https://pds.example",
            "digest failed",
        )
        .lower(ExecutionFailure::InstructionDigest(root));
        let hop1 = failure.source().expect("ExecutionFailure source");
        assert!(hop1.downcast_ref::<ExecutionFailure>().is_some());
        let hop2 = hop1.source().expect("Sha256Error source");
        assert_eq!(hop2.downcast_ref::<Sha256Error>(), Some(&root));
    }
}
