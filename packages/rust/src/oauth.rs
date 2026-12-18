mod dpop;
mod http;
pub(crate) mod metadata;
pub mod nonce;
mod nonce_retry;
mod protocol;
mod runtime;
pub mod slot;
pub mod store;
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
    ActiveRecord, NonceKey, OAuthSessionStore, OAuthStoreFailure, OAuthStoreOperation,
    OAuthStoredBytes, PendingKey,
};
pub use values::{DpopNonce, DpopNonceNamespace};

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
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthFailureKind {
    Predicate(OAuthPredicate),
    Store,
    Superseded,
    LockTimedOut,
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
#[derive(Clone)]
pub struct SafeOAuthCause {
    pub io_kind: Option<std::io::ErrorKind>,
    pub tls_stage: Option<OAuthTlsStage>,
    pub store_operation: Option<OAuthStoreOperation>,
    pub metadata_condition: Option<OAuthMetadataCondition>,
    pub hash: Option<neco_sha2::Sha256Error>,
    pub field: Option<&'static str>,
    pub expected: Option<slot::SessionRevision>,
    pub found: Option<slot::SessionRevision>,
    pub lock_path: Option<std::path::PathBuf>,
    pub lock_limit: Option<std::time::Duration>,
    pub source: Option<std::sync::Arc<dyn std::error::Error + Send + Sync + 'static>>,
}
impl fmt::Debug for SafeOAuthCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeOAuthCause")
            .field("io_kind", &self.io_kind)
            .field("tls_stage", &self.tls_stage)
            .field("store_operation", &self.store_operation)
            .field("metadata_condition", &self.metadata_condition)
            .field("hash", &self.hash)
            .field("field", &self.field)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("lock_path", &self.lock_path)
            .field("lock_limit", &self.lock_limit)
            .finish()
    }
}
impl fmt::Display for SafeOAuthCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(field) = self.field {
            return write!(f, "OAuth cause {field}");
        }
        write!(f, "OAuth cause {:?}", self)
    }
}
impl std::error::Error for SafeOAuthCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.hash
            .as_ref()
            .map(|error| error as &(dyn std::error::Error + 'static))
            .or_else(|| {
                self.source
                    .as_deref()
                    .map(|error| error as &(dyn std::error::Error + 'static))
            })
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
                field: None,
                expected: None,
                found: None,
                lock_path: None,
                lock_limit: None,
                source: None,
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
        match cause {
            OAuthStoreFailure::Io {
                operation: store_op,
                source,
            } => {
                let mut f = Self::new(operation, stage, OAuthFailureKind::Store);
                f.cause.io_kind = Some(source.kind());
                f.cause.store_operation = Some(store_op);
                f.cause.source = Some(source);
                f
            }
            OAuthStoreFailure::InvalidBytes => {
                let mut f = Self::new(operation, stage, OAuthFailureKind::Store);
                f.cause.store_operation = Some(OAuthStoreOperation::Decode);
                f
            }
            OAuthStoreFailure::LockTimedOut { path, limit } => {
                let mut f = Self::new(operation, stage, OAuthFailureKind::LockTimedOut);
                f.cause.store_operation = Some(OAuthStoreOperation::LockRefresh);
                f.cause.lock_path = Some(path.clone());
                f.cause.lock_limit = Some(limit);
                f.cause.source = Some(std::sync::Arc::new(OAuthStoreFailure::LockTimedOut {
                    path,
                    limit,
                }));
                f
            }
            OAuthStoreFailure::Superseded { expected, found } => {
                let mut f = Self::new(operation, stage, OAuthFailureKind::Superseded);
                f.cause.store_operation = Some(OAuthStoreOperation::ReplaceActive);
                f.cause.expected = Some(expected);
                f.cause.found = Some(found);
                f.cause.source = Some(std::sync::Arc::new(OAuthStoreFailure::Superseded {
                    expected,
                    found,
                }));
                f
            }
        }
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
