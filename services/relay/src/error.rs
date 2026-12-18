use neco_atproto::subscription::{SubscriptionCursor, SubscriptionFailure};
use neco_atproto_datum::error::DatumError;
use neco_atproto_sync::{
    error::SyncError, event_bus::CommitPublishError, EventBusError, EventChannelError,
};
use std::{fmt, time::Instant};

#[derive(Debug)]
pub enum RelayFailure {
    OperationPath {
        path: String,
    },
    IndexPoisoned,
    DatumIndex {
        source: DatumError,
    },
    Send {
        source: std::io::Error,
    },
    Frame {
        source: SyncError,
    },
    Replay {
        source: EventBusError,
        error_frame: Option<Box<RelayFailure>>,
    },
    Channel {
        source: EventChannelError,
    },
}

impl fmt::Display for RelayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OperationPath { path } => {
                write!(f, "operation path has no collection separator: {path}")
            }
            Self::IndexPoisoned => f.write_str("datum index lock poisoned"),
            Self::DatumIndex { source } => write!(f, "datum index insert failed: {source}"),
            Self::Send { source } => write!(f, "relay frame send failed: {source}"),
            Self::Frame { source } => write!(f, "relay frame encode failed: {source}"),
            Self::Replay {
                source,
                error_frame: Some(frame_error),
            } => write!(
                f,
                "relay replay failed: {source} (error frame: {frame_error})"
            ),
            Self::Replay {
                source,
                error_frame: None,
            } => write!(f, "relay replay failed: {source}"),
            Self::Channel { source } => write!(f, "relay event channel failed: {source}"),
        }
    }
}

impl std::error::Error for RelayFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::OperationPath { .. } | Self::IndexPoisoned => None,
            Self::DatumIndex { source } => Some(source),
            Self::Send { source } => Some(source),
            Self::Frame { source } => Some(source),
            Self::Replay { source, .. } => Some(source),
            Self::Channel { source } => Some(source),
        }
    }
}

#[derive(Debug)]
pub enum BgsCause {
    Subscription(SubscriptionFailure),
    Index(RelayFailure),
    Projection(SyncError),
    Publication(CommitPublishError),
    DeadlineExceeded { deadline: Instant },
}

#[derive(Debug)]
pub struct BgsFailure {
    pub processed: Option<SubscriptionCursor>,
    pub cause: BgsCause,
}

impl fmt::Display for BgsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BGS failure at processed {:?}: {:?}",
            self.processed, self.cause
        )
    }
}

impl std::error::Error for BgsFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            BgsCause::Subscription(cause) => Some(cause),
            BgsCause::Publication(cause) => Some(cause),
            BgsCause::Index(cause) => Some(cause),
            BgsCause::Projection(cause) => Some(cause),
            BgsCause::DeadlineExceeded { .. } => None,
        }
    }
}
