use neco_atproto::subscription::{SubscriptionCursor, SubscriptionFailure};
use neco_atproto_sync::{error::SyncError, event_bus::CommitPublishError};
use std::{fmt, time::Instant};

#[derive(Debug)]
pub enum BgsCause {
    Subscription(SubscriptionFailure),
    Index(SyncError),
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
            BgsCause::Index(cause) | BgsCause::Projection(cause) => Some(cause),
            BgsCause::DeadlineExceeded { .. } => None,
        }
    }
}
