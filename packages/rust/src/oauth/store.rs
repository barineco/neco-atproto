use super::{
    metadata::ServerOrigin,
    slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
    values::{DpopNonce, DpopNonceNamespace},
};
use std::{fmt, path::PathBuf, sync::Arc, time::Duration};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PendingKey {
    pub(super) identity: String,
}

impl PendingKey {
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
        }
    }

    pub fn opaque_id(&self) -> &str {
        &self.identity
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActiveRecord;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NonceKey {
    origin: String,
    namespace: DpopNonceNamespace,
}

impl NonceKey {
    pub(crate) fn new(origin: &ServerOrigin, namespace: DpopNonceNamespace) -> Self {
        Self {
            origin: origin.as_url().origin().ascii_serialization(),
            namespace,
        }
    }

    pub fn from_origin_str(
        origin: &str,
        namespace: DpopNonceNamespace,
    ) -> Result<Self, crate::http_url::HttpUrlFailure> {
        let parsed = crate::http_url::HttpUrl::parse(origin)?;
        Ok(Self {
            origin: parsed.as_url().origin().ascii_serialization(),
            namespace,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn namespace(&self) -> DpopNonceNamespace {
        self.namespace
    }

    pub fn file_name(&self) -> Result<String, neco_sha2::Sha256Error> {
        use std::fmt::Write;
        let ns = match self.namespace {
            DpopNonceNamespace::Authorization => "authorization",
            DpopNonceNamespace::Resource => "resource",
        };
        let input = format!("{}\0{}", self.origin, ns);
        let digest = neco_sha2::Sha256::digest(input.as_bytes())?;
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(hex, "{byte:02x}");
        }
        Ok(format!("dpop-nonce-{hex}.json"))
    }
}

#[derive(Clone)]
pub struct OAuthStoredBytes(Vec<u8>);

impl OAuthStoredBytes {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, OAuthStoreFailure> {
        if bytes.is_empty() || bytes.len() > 1024 * 1024 {
            return Err(OAuthStoreFailure::invalid_bytes());
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for OAuthStoredBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStoredBytes")
            .field("byte_count", &self.0.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthStoreOperation {
    Load,
    Save,
    Remove,
    Decode,
    Encode,
    ReadActive,
    ReplaceActive,
    ClearActive,
    LockRefresh,
    LockSlot,
    ReadNonce,
    WriteNonce,
}

#[derive(Clone, Debug)]
pub enum OAuthStoreFailure {
    Io {
        operation: OAuthStoreOperation,
        source: Arc<std::io::Error>,
    },
    InvalidBytes,
    LockTimedOut {
        path: PathBuf,
        limit: Duration,
    },
    Superseded {
        expected: SessionRevision,
        found: SessionRevision,
    },
}

impl OAuthStoreFailure {
    pub fn io(operation: OAuthStoreOperation, source: std::io::Error) -> Self {
        Self::Io {
            operation,
            source: Arc::new(source),
        }
    }

    pub fn invalid_bytes() -> Self {
        Self::InvalidBytes
    }

    pub fn lock_timed_out(path: PathBuf, limit: Duration) -> Self {
        Self::LockTimedOut { path, limit }
    }

    pub fn superseded(expected: SessionRevision, found: SessionRevision) -> Self {
        Self::Superseded { expected, found }
    }

    pub fn operation(&self) -> Option<OAuthStoreOperation> {
        match self {
            Self::Io { operation, .. } => Some(*operation),
            Self::InvalidBytes => Some(OAuthStoreOperation::Decode),
            Self::LockTimedOut { .. } => Some(OAuthStoreOperation::LockRefresh),
            Self::Superseded { .. } => Some(OAuthStoreOperation::ReplaceActive),
        }
    }

    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io { source, .. } => Some(source.kind()),
            Self::InvalidBytes | Self::LockTimedOut { .. } | Self::Superseded { .. } => None,
        }
    }
}

impl fmt::Display for OAuthStoreFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { operation, source } => {
                write!(f, "OAuth store {operation:?}: {}", source.kind())
            }
            Self::InvalidBytes => f.write_str("OAuth store invalid bytes"),
            Self::LockTimedOut { path, limit } => write!(
                f,
                "OAuth store lock timed out at {} after {}s",
                path.display(),
                limit.as_secs()
            ),
            Self::Superseded { expected, found } => write!(
                f,
                "OAuth store session superseded (expected {expected}, found {found})"
            ),
        }
    }
}

impl std::error::Error for OAuthStoreFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source.as_ref()),
            Self::InvalidBytes | Self::LockTimedOut { .. } | Self::Superseded { .. } => None,
        }
    }
}

/// ```compile_fail,E0308
/// use neco_atproto::oauth::store::*; fn f(s: &mut dyn OAuthSessionStore, b: &OAuthStoredBytes) { let _ = s.save(&ActiveRecord, b); }
/// ```
pub trait OAuthSessionStore {
    fn load(&mut self, key: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure>;
    fn save(&mut self, key: &PendingKey, bytes: &OAuthStoredBytes)
        -> Result<(), OAuthStoreFailure>;
    fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure>;
    fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure>;
    fn replace_active(
        &mut self,
        expected: SessionRevision,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure>;
    fn clear_active(
        &mut self,
        expected: SessionRevision,
    ) -> Result<SessionRevision, OAuthStoreFailure>;
    fn lock_refresh(&mut self, wait: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure>;
    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure>;
    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn store_failure_keeps_source() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "secret-path-note");
        let failure = OAuthStoreFailure::io(OAuthStoreOperation::Save, io_err);
        let cloned = failure.clone();
        let src = cloned
            .source()
            .and_then(|err| err.downcast_ref::<std::io::Error>())
            .expect("io::Error source");
        assert_eq!(src.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(cloned.io_kind(), Some(std::io::ErrorKind::PermissionDenied));
        assert_eq!(cloned.operation(), Some(OAuthStoreOperation::Save));
    }
}
