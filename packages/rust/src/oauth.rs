mod dpop;
mod http;
pub(crate) mod metadata;
mod protocol;
mod runtime;
mod store;
pub(crate) mod values;

pub use http::{OAuthHttpClient, OAuthResourceRequest, OAuthResponse};
pub use metadata::OAuthMetadataCondition;
pub use protocol::{
    oauth_abandon, oauth_begin, oauth_complete, oauth_refresh, oauth_resource, OAuthAbandonment,
    OAuthAuthorization, OAuthClient, OAuthLoginSubject, OAuthPendingHandle,
};
pub(crate) use protocol::{resource_checked, resource_entry};
pub use runtime::{OAuthCancellationSignal, OAuthExecutionControl};
use std::fmt;
pub use store::{
    OAuthSessionStore, OAuthStoreFailure, OAuthStoreKey, OAuthStoreOperation, OAuthStoreSlot,
    OAuthStoredBytes,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OAuthNetwork {
    Public,
    Development,
}
impl OAuthNetwork {
    pub(crate) fn permits_url(self, url: &url::Url) -> bool {
        url.host().is_some()
            && (url.scheme() == "https"
                || (self == Self::Development
                    && url.scheme() == "http"
                    && match url.host() {
                        Some(url::Host::Domain(host)) => host == "localhost",
                        Some(url::Host::Ipv4(address)) => address.is_loopback(),
                        Some(url::Host::Ipv6(address)) => address.is_loopback(),
                        None => false,
                    }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthOperation {
    Begin,
    Complete,
    Refresh,
    Resource,
    Abandon,
    Decode,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthStage {
    Input,
    Runtime,
    ResourceMetadata,
    AuthorizationMetadata,
    Pending,
    Par,
    Callback,
    Token,
    Active,
    Resource,
    Store,
    Crypto,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthPredicate {
    Input,
    Identity,
    Resource,
    Metadata,
    Client,
    Scope,
    State,
    Issuer,
    Subject,
    TokenType,
    Token,
    Refresh,
    Key,
    Nonce,
    Callback,
    RequestUri,
    Status,
    MediaType,
    Encoding,
    BodyLimit,
    Schema,
    Duplicate,
    Generation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthFailureKind {
    Predicate(OAuthPredicate),
    Store,
    MissingSession,
    Consumed,
    Clock,
    Entropy,
    Identity,
    Crypto,
    Deadline,
    Cancelled,
    Http,
    Dns,
    Address,
    Configuration,
    Decode,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthDispatchId(pub(crate) String);
impl OAuthDispatchId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OAuthDispatchState {
    NotStarted,
    BeforeDispatch { id: OAuthDispatchId },
    Dispatched { id: OAuthDispatchId },
    ResponseObserved { id: OAuthDispatchId, status: u16 },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthTlsStage {
    Handshake,
}
#[derive(Clone, Debug)]
pub struct SafeOAuthCause {
    pub io_kind: Option<std::io::ErrorKind>,
    pub tls_stage: Option<OAuthTlsStage>,
    pub store_operation: Option<OAuthStoreOperation>,
    pub metadata_condition: Option<OAuthMetadataCondition>,
    pub hash: Option<neco_sha2::Sha256Error>,
}
impl fmt::Display for SafeOAuthCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OAuth cause {:?}", self)
    }
}
impl std::error::Error for SafeOAuthCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.hash
            .as_ref()
            .map(|error| error as &(dyn std::error::Error + 'static))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthErrorCode(String);
impl OAuthErrorCode {
    pub fn parse(value: String) -> Option<Self> {
        if value.is_empty()
            || value.len() > 64
            || !value.bytes().all(|byte| {
                (0x20..=0x21).contains(&byte)
                    || (0x23..=0x5b).contains(&byte)
                    || (0x5d..=0x7e).contains(&byte)
            })
        {
            return None;
        }
        Some(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
#[derive(Clone, Debug)]
pub struct OAuthFailure {
    pub operation: OAuthOperation,
    pub stage: OAuthStage,
    pub kind: OAuthFailureKind,
    pub dispatch: OAuthDispatchState,
    pub server: Option<String>,
    pub server_error: Option<OAuthErrorCode>,
    pub byte_count: Option<usize>,
    pub header_name: Option<&'static str>,
    pub cause: SafeOAuthCause,
}
impl OAuthFailure {
    pub(crate) fn new(
        operation: OAuthOperation,
        stage: OAuthStage,
        kind: OAuthFailureKind,
    ) -> Self {
        Self {
            operation,
            stage,
            kind,
            dispatch: OAuthDispatchState::NotStarted,
            server: None,
            server_error: None,
            byte_count: None,
            header_name: None,
            cause: SafeOAuthCause {
                io_kind: None,
                tls_stage: None,
                store_operation: None,
                metadata_condition: None,
                hash: None,
            },
        }
    }
    pub(crate) fn predicate(
        operation: OAuthOperation,
        stage: OAuthStage,
        predicate: OAuthPredicate,
    ) -> Self {
        Self::new(operation, stage, OAuthFailureKind::Predicate(predicate))
    }
    pub(crate) fn at(mut self, operation: OAuthOperation, stage: OAuthStage) -> Self {
        self.operation = operation;
        self.stage = stage;
        self
    }
    pub(crate) fn observed(mut self, response: &OAuthResponse) -> Self {
        self.dispatch = response.dispatch.clone();
        self.server = response.server.clone();
        self.server_error = response.server_error();
        self
    }
    pub(crate) fn store(
        operation: OAuthOperation,
        stage: OAuthStage,
        cause: OAuthStoreFailure,
    ) -> Self {
        let mut f = Self::new(operation, stage, OAuthFailureKind::Store);
        f.cause.io_kind = cause.io_kind;
        f.cause.store_operation = Some(cause.operation);
        f
    }
}
impl fmt::Display for OAuthFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OAuth {:?} {:?}: {:?}",
            self.operation, self.stage, self.kind
        )?;
        if let Some(server) = &self.server {
            write!(f, ", server {server}")?;
        }
        if let OAuthDispatchState::ResponseObserved { status, .. } = &self.dispatch {
            write!(f, ", HTTP {status}")?;
        }
        if let Some(code) = &self.server_error {
            write!(f, ", error {}", code.as_str())?;
        }
        Ok(())
    }
}
impl std::error::Error for OAuthFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

#[cfg(test)]
mod tests;
