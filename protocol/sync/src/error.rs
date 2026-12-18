//! Error types for sync stream helpers.

use neco_cbor::{DecodeError, EncodeError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    Decode(&'static str),
    Encode(&'static str),
    InvalidFrame(&'static str),
    InvalidHeader(&'static str),
    CborDecode(DecodeError),
    CborEncode(EncodeError),
    SequencingClock {
        before_epoch: std::time::Duration,
    },
    WebSocketError(String),
    Protocol {
        name: String,
        message: Option<String>,
    },
    DecodeAccess {
        condition: &'static str,
        cause: neco_cbor::AccessError,
    },
    HeaderAccess {
        condition: &'static str,
        cause: neco_cbor::AccessError,
    },
    DecodeDid {
        condition: &'static str,
        cause: neco_atproto_core::DidError,
    },
    DecodeTid {
        condition: &'static str,
        cause: neco_atproto_core::TidError,
    },
    DecodeDatetime {
        condition: &'static str,
        cause: neco_atproto_core::DatetimeError,
    },
    DecodeHandle {
        condition: &'static str,
        cause: neco_atproto_core::HandleError,
    },
    DecodeCid {
        condition: &'static str,
        cause: neco_atproto_core::CidError,
    },
    EncodeCid(neco_cid::CidError),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decode(condition)
            | Self::Encode(condition)
            | Self::InvalidFrame(condition)
            | Self::InvalidHeader(condition) => f.write_str(condition),
            Self::CborDecode(cause) => write!(f, "CBOR decoding failed: {cause}"),
            Self::CborEncode(cause) => write!(f, "CBOR encoding failed: {cause}"),
            Self::SequencingClock { before_epoch } => write!(
                f,
                "event sequencing clock is {before_epoch:?} before Unix epoch"
            ),
            Self::WebSocketError(message) => write!(f, "WebSocket failed: {message}"),
            Self::Protocol { name, message } => {
                f.write_str(name)?;
                if let Some(message) = message {
                    write!(f, ": {message}")?;
                }
                Ok(())
            }
            Self::DecodeAccess { condition, cause } | Self::HeaderAccess { condition, cause } => {
                write!(f, "{condition}: {cause:?}")
            }
            Self::DecodeDid { condition, cause } => write!(f, "{condition}: {cause}"),
            Self::DecodeTid { condition, cause } => write!(f, "{condition}: {cause}"),
            Self::DecodeDatetime { condition, cause } => write!(f, "{condition}: {cause}"),
            Self::DecodeHandle { condition, cause } => write!(f, "{condition}: {cause}"),
            Self::DecodeCid { condition, cause } => write!(f, "{condition}: {cause}"),
            Self::EncodeCid(cause) => write!(f, "invalid cid multibase string: {cause}"),
        }
    }
}

impl std::error::Error for SyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CborDecode(cause) => Some(cause),
            Self::CborEncode(cause) => Some(cause),
            Self::DecodeDid { cause, .. } => Some(cause),
            Self::DecodeTid { cause, .. } => Some(cause),
            Self::DecodeDatetime { cause, .. } => Some(cause),
            Self::DecodeHandle { cause, .. } => Some(cause),
            Self::DecodeCid { cause, .. } => Some(cause),
            Self::EncodeCid(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketPhase {
    Resolution,
    Connect,
    Tls,
    Upgrade,
    Read,
    Write,
    Close,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebSocketCondition {
    Io(std::io::ErrorKind),
    Timeout,
    DeadlineExceeded,
    UpgradeRejected(u16),
    Protocol,
    Tls,
    AlreadyOwned,
    NoAddresses,
    UnsupportedTextFrame,
    UnexpectedMessage,
    Endpoint,
}
#[derive(Clone, PartialEq, Eq)]
pub struct WebSocketHttpEvidence {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Option<Vec<u8>>,
}
impl std::fmt::Debug for WebSocketHttpEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketHttpEvidence")
            .field("status", &self.status)
            .finish()
    }
}

#[cfg(feature = "websocket")]
mod socket_failure {
    use super::*;
    use std::{error::Error, fmt, io, time::Instant};
    enum OriginalCause {
        Io(io::Error),
        WebSocket(tungstenite::Error),
        Tls(rustls::Error),
        ServerName(rustls::pki_types::InvalidDnsNameError),
    }
    pub struct WebSocketFailure {
        pub phase: WebSocketPhase,
        pub condition: WebSocketCondition,
        endpoint: String,
        deadline: Option<Instant>,
        http: Option<Box<WebSocketHttpEvidence>>,
        cause: Option<Box<OriginalCause>>,
    }
    impl WebSocketFailure {
        pub(crate) fn new(
            endpoint: &str,
            phase: WebSocketPhase,
            condition: WebSocketCondition,
            deadline: Option<Instant>,
        ) -> Self {
            Self {
                phase,
                condition,
                endpoint: endpoint.into(),
                deadline,
                http: None,
                cause: None,
            }
        }
        pub(crate) fn io(
            endpoint: &str,
            phase: WebSocketPhase,
            cause: io::Error,
            deadline: Option<Instant>,
            expired: bool,
        ) -> Self {
            let condition = if expired {
                WebSocketCondition::DeadlineExceeded
            } else if cause.kind() == io::ErrorKind::TimedOut {
                WebSocketCondition::Timeout
            } else if phase == WebSocketPhase::Tls
                && cause
                    .get_ref()
                    .is_some_and(|source| source.is::<rustls::Error>())
            {
                WebSocketCondition::Tls
            } else {
                WebSocketCondition::Io(cause.kind())
            };
            let mut failure = Self::new(endpoint, phase, condition, deadline);
            failure.cause = Some(Box::new(OriginalCause::Io(cause)));
            failure
        }
        pub(crate) fn websocket(
            endpoint: &str,
            phase: WebSocketPhase,
            cause: tungstenite::Error,
            deadline: Option<Instant>,
            expired: bool,
        ) -> Self {
            let condition = match &cause {
                tungstenite::Error::Io(_) if expired => WebSocketCondition::DeadlineExceeded,
                tungstenite::Error::Io(error) if error.kind() == io::ErrorKind::TimedOut => {
                    WebSocketCondition::Timeout
                }
                tungstenite::Error::Io(error) => WebSocketCondition::Io(error.kind()),
                tungstenite::Error::Tls(_) => WebSocketCondition::Tls,
                tungstenite::Error::Http(response) => {
                    WebSocketCondition::UpgradeRejected(response.status().as_u16())
                }
                _ => WebSocketCondition::Protocol,
            };
            let mut failure = Self::new(endpoint, phase, condition, deadline);
            if let tungstenite::Error::Http(response) = &cause {
                failure.http = Some(Box::new(WebSocketHttpEvidence {
                    status: response.status().as_u16(),
                    headers: response
                        .headers()
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
                        .collect(),
                    body: response.body().clone(),
                }));
            }
            failure.cause = Some(Box::new(OriginalCause::WebSocket(cause)));
            failure
        }
        pub(crate) fn tls(endpoint: &str, cause: rustls::Error, deadline: Option<Instant>) -> Self {
            let mut failure = Self::new(
                endpoint,
                WebSocketPhase::Tls,
                WebSocketCondition::Tls,
                deadline,
            );
            failure.cause = Some(Box::new(OriginalCause::Tls(cause)));
            failure
        }
        pub(crate) fn server_name(
            endpoint: &str,
            cause: rustls::pki_types::InvalidDnsNameError,
            deadline: Option<Instant>,
        ) -> Self {
            let mut failure = Self::new(
                endpoint,
                WebSocketPhase::Tls,
                WebSocketCondition::Endpoint,
                deadline,
            );
            failure.cause = Some(Box::new(OriginalCause::ServerName(cause)));
            failure
        }
        pub fn endpoint(&self) -> &str {
            &self.endpoint
        }
        pub fn deadline(&self) -> Option<Instant> {
            self.deadline
        }
        pub fn http_evidence(&self) -> Option<&WebSocketHttpEvidence> {
            self.http.as_deref()
        }
        pub fn raw_cause(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
            self.cause.as_deref().map(|cause| match cause {
                OriginalCause::Io(value) => value as &(dyn Error + Send + Sync),
                OriginalCause::WebSocket(value) => value,
                OriginalCause::Tls(value) => value,
                OriginalCause::ServerName(value) => value,
            })
        }
        pub fn io_cause(&self) -> Option<&io::Error> {
            match self.cause.as_deref()? {
                OriginalCause::Io(value) => Some(value),
                OriginalCause::WebSocket(tungstenite::Error::Io(value)) => Some(value),
                _ => None,
            }
        }
        pub fn raw_os_error(&self) -> Option<i32> {
            let mut cause = self.io_cause()?;
            loop {
                if let Some(code) = cause.raw_os_error() {
                    return Some(code);
                }
                cause = cause.get_ref()?.downcast_ref::<io::Error>()?;
            }
        }
        pub(crate) fn legacy(self) -> SyncError {
            SyncError::WebSocketError(format!("{self}"))
        }
    }
    impl fmt::Debug for WebSocketFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("WebSocketFailure")
                .field("phase", &self.phase)
                .field("condition", &self.condition)
                .finish()
        }
    }
    impl fmt::Display for WebSocketFailure {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "WebSocket {:?}: {:?}", self.phase, self.condition)
        }
    }
    impl Error for WebSocketFailure {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.raw_cause()
                .map(|cause| cause as &(dyn Error + 'static))
        }
    }
}
#[cfg(feature = "websocket")]
pub use socket_failure::WebSocketFailure;

#[cfg(all(test, feature = "websocket"))]
mod tests {
    use super::*;
    use std::error::Error;
    use std::io;

    #[test]
    fn websocket_failure_source_downcasts_to_underlying_io_error() {
        let failure = WebSocketFailure::io(
            "wss://pds.example",
            WebSocketPhase::Connect,
            io::Error::new(io::ErrorKind::ConnectionRefused, "refused"),
            None,
            false,
        );
        let source = failure.source().expect("io::Error source");
        let io_err = source
            .downcast_ref::<io::Error>()
            .expect("downcast io::Error");
        assert_eq!(io_err.kind(), io::ErrorKind::ConnectionRefused);
    }
}
