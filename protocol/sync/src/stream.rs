//! Stream source traits and test helpers.

use crate::decode::RawFrame;
use crate::error::SyncError;
use crate::helper::SubscribeReposCursor;
use std::collections::VecDeque;

pub trait FrameSource {
    fn next_frame(&mut self) -> Result<Option<RawFrame>, SyncError>;
}

#[derive(Debug, Clone)]
pub struct VecFrameSource {
    frames: VecDeque<RawFrame>,
}

impl VecFrameSource {
    pub fn new(frames: Vec<RawFrame>) -> Self {
        Self {
            frames: frames.into(),
        }
    }
}

impl FrameSource for VecFrameSource {
    fn next_frame(&mut self) -> Result<Option<RawFrame>, SyncError> {
        Ok(self.frames.pop_front())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectDecision {
    Continue,
    ReconnectFrom(Option<SubscribeReposCursor>),
    BackfillFrom(SubscribeReposCursor),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectPolicy {
    max_backfill_gap: u64,
}

impl ReconnectPolicy {
    pub fn new(max_backfill_gap: u64) -> Self {
        Self { max_backfill_gap }
    }

    pub fn on_sequence_gap(
        &self,
        last_seen: Option<SubscribeReposCursor>,
        next_seen: SubscribeReposCursor,
    ) -> ReconnectDecision {
        let Some(last_seen) = last_seen else {
            return ReconnectDecision::ReconnectFrom(None);
        };

        let expected = last_seen.as_u64().saturating_add(1);
        let actual = next_seen.as_u64();

        if actual <= expected {
            return ReconnectDecision::Continue;
        }

        let gap = actual - expected;

        if gap <= self.max_backfill_gap {
            ReconnectDecision::BackfillFrom(SubscribeReposCursor::new(expected))
        } else {
            ReconnectDecision::ReconnectFrom(Some(last_seen))
        }
    }
}
