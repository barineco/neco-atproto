use core::fmt;

/// XRPC サーバーエラー応答。ATProto の `{ error, message }` 形式に対応する。
#[derive(Debug)]
pub struct XrpcErrorResponse {
    pub status: u16,
    pub error: Option<String>,
    pub message: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl XrpcErrorResponse {
    pub fn new(status: u16, error: Option<String>, message: Option<String>) -> Self {
        Self {
            status,
            error,
            message,
            source: None,
        }
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }
}

impl PartialEq for XrpcErrorResponse {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status && self.error == other.error && self.message == other.message
    }
}

impl Eq for XrpcErrorResponse {}

impl fmt::Display for XrpcErrorResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.error, &self.message) {
            (Some(error), Some(message)) => write!(f, "{} ({}): {}", self.status, error, message),
            (Some(error), None) => write!(f, "{} ({})", self.status, error),
            (None, Some(message)) => write!(f, "{}: {}", self.status, message),
            (None, None) => write!(f, "{}", self.status),
        }
    }
}

impl std::error::Error for XrpcErrorResponse {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthInfo {
    pub did: String,
    pub scope: AuthScope,
}

impl AuthInfo {
    pub fn anonymous() -> Self {
        Self {
            did: String::new(),
            scope: AuthScope::Transitional,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScope {
    Full,
    Transitional,
}

impl fmt::Display for AuthScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => write!(f, "full"),
            Self::Transitional => write!(f, "transitional"),
        }
    }
}
