// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use crate::{
    credentials::{RefreshState, StoredSession},
    oauth::{OAuthSessionStore, OAuthStoreFailure},
    refresh_exchange::{ExchangeReport, RefreshExchange, UnknownCause},
};
use std::{fmt, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionRevision {
    pub epoch: u128,
    pub revision: u64,
}

impl SessionRevision {
    pub const ABSENT: Self = Self {
        epoch: 0,
        revision: 0,
    };

    pub const fn new(epoch: u128, revision: u64) -> Self {
        Self { epoch, revision }
    }

    pub const fn is_absent(self) -> bool {
        self.epoch == 0 && self.revision == 0
    }

    pub fn next(self) -> Option<Self> {
        self.revision.checked_add(1).map(|revision| Self {
            epoch: self.epoch,
            revision,
        })
    }

    pub fn epoch_hex(self) -> String {
        format!("{:032x}", self.epoch)
    }

    pub fn parse_epoch_hex(text: &str) -> Option<u128> {
        if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u128::from_str_radix(text, 16).ok()
    }
}

impl fmt::Debug for SessionRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionRevision({:032x}:{})", self.epoch, self.revision)
    }
}

impl fmt::Display for SessionRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:032x}:{}", self.epoch, self.revision)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Versioned<T> {
    pub revision: SessionRevision,
    pub value: T,
}

impl<T> Versioned<T> {
    pub fn new(revision: SessionRevision, value: T) -> Self {
        Self { revision, value }
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Versioned<U> {
        Versioned {
            revision: self.revision,
            value: f(self.value),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Occupant {
    Vacant,
    Session(StoredSession),
}

pub struct RefreshLockGuard {
    release: Option<Box<dyn FnOnce() + Send>>,
}

impl RefreshLockGuard {
    pub fn new(release: impl FnOnce() + Send + 'static) -> Self {
        Self {
            release: Some(Box::new(release)),
        }
    }
}

impl Drop for RefreshLockGuard {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

impl fmt::Debug for RefreshLockGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshLockGuard")
            .field("active", &self.release.is_some())
            .finish()
    }
}

/// ```compile_fail,E0451
/// fn check() { let _ = neco_atproto::oauth::slot::RefreshSection { _guard: neco_atproto::oauth::slot::RefreshLockGuard::new(|| {}) }; }
/// ```
#[derive(Debug)]
pub struct RefreshSection {
    _guard: RefreshLockGuard,
}

impl RefreshSection {
    pub fn new(guard: RefreshLockGuard) -> Self {
        Self { _guard: guard }
    }
}

/// ```compile_fail,E0624
/// fn check(s: neco_atproto::oauth::slot::RefreshSection) { let _ = neco_atproto::oauth::slot::RefreshGrant::new(todo!(), neco_atproto::oauth::slot::SessionRevision::ABSENT, s); }
/// ```
pub struct RefreshGrant {
    before_consume: StoredSession,
    consumed_revision: SessionRevision,
    _section: RefreshSection,
}

impl fmt::Debug for RefreshGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshGrant")
            .field("binding", self.before_consume.binding())
            .field("consumed_revision", &self.consumed_revision)
            .finish()
    }
}

impl RefreshGrant {
    fn new(
        before_consume: StoredSession,
        consumed_revision: SessionRevision,
        section: RefreshSection,
    ) -> Self {
        Self {
            before_consume,
            consumed_revision,
            _section: section,
        }
    }

    pub fn consumed_revision(&self) -> SessionRevision {
        self.consumed_revision
    }

    pub(crate) fn session(&self) -> &StoredSession {
        &self.before_consume
    }

    pub fn complete<S: OAuthSessionStore + ?Sized>(
        self,
        store: &mut S,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        let Self {
            consumed_revision,
            _section,
            ..
        } = self;
        let result = store.replace_active(consumed_revision, next);
        drop(_section);
        result
    }

    pub fn restore<S: OAuthSessionStore + ?Sized>(
        self,
        store: &mut S,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        let Self {
            before_consume,
            consumed_revision,
            _section,
        } = self;
        let result = store.replace_active(consumed_revision, Occupant::Session(before_consume));
        drop(_section);
        result
    }

    pub fn complete_clear<S: OAuthSessionStore + ?Sized>(
        self,
        store: &mut S,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        let Self {
            consumed_revision,
            _section,
            ..
        } = self;
        let result = store.clear_active(consumed_revision);
        drop(_section);
        result
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumePurpose {
    Refresh,
    Logout { force: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumeRejection {
    MissingSession,
    MissingRefreshToken,
    RefreshConsumed,
    Superseded {
        expected: SessionRevision,
        found: SessionRevision,
    },
}

#[derive(Debug)]
pub enum ConsumeOutcome {
    Grant(RefreshGrant),
    AlreadyRefreshed(Versioned<StoredSession>),
    Cleared(SessionRevision),
    Rejected(ConsumeRejection),
}

pub trait RefreshConsumer {
    fn consume(
        &mut self,
        expected: SessionRevision,
        purpose: ConsumePurpose,
        wait: Duration,
    ) -> Result<ConsumeOutcome, OAuthStoreFailure>;
}

impl<S: OAuthSessionStore + ?Sized> RefreshConsumer for S {
    fn consume(
        &mut self,
        expected: SessionRevision,
        purpose: ConsumePurpose,
        wait: Duration,
    ) -> Result<ConsumeOutcome, OAuthStoreFailure> {
        let guard = self.lock_refresh(wait)?;
        let section = RefreshSection::new(guard);
        let current = self.read_active()?;
        match (purpose, current.value) {
            (_, Occupant::Vacant) => Ok(ConsumeOutcome::Rejected(ConsumeRejection::MissingSession)),
            (ConsumePurpose::Refresh, Occupant::Session(session)) => {
                match session.refresh_state() {
                    RefreshState::Available(_) if current.revision != expected => Ok(
                        ConsumeOutcome::AlreadyRefreshed(Versioned::new(current.revision, session)),
                    ),
                    RefreshState::Available(_) => {
                        let consumed_session = session
                            .with_consumed_refresh()
                            .ok_or(OAuthStoreFailure::InvalidBytes)?;
                        let r_consumed = self.replace_active(
                            current.revision,
                            Occupant::Session(consumed_session),
                        )?;
                        Ok(ConsumeOutcome::Grant(RefreshGrant::new(
                            session, r_consumed, section,
                        )))
                    }
                    RefreshState::Consumed => {
                        Ok(ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed))
                    }
                    RefreshState::Unavailable => Ok(ConsumeOutcome::Rejected(
                        ConsumeRejection::MissingRefreshToken,
                    )),
                }
            }
            (ConsumePurpose::Logout { force }, Occupant::Session(session)) => {
                if current.revision != expected {
                    return Ok(ConsumeOutcome::Rejected(ConsumeRejection::Superseded {
                        expected,
                        found: current.revision,
                    }));
                }
                match session.refresh_state() {
                    RefreshState::Available(_) => {
                        let consumed_session = session
                            .with_consumed_refresh()
                            .ok_or(OAuthStoreFailure::InvalidBytes)?;
                        let r_consumed = self.replace_active(
                            current.revision,
                            Occupant::Session(consumed_session),
                        )?;
                        Ok(ConsumeOutcome::Grant(RefreshGrant::new(
                            session, r_consumed, section,
                        )))
                    }
                    RefreshState::Consumed | RefreshState::Unavailable if force => {
                        let r_next = self.clear_active(current.revision)?;
                        Ok(ConsumeOutcome::Cleared(r_next))
                    }
                    RefreshState::Consumed => {
                        Ok(ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed))
                    }
                    RefreshState::Unavailable => Ok(ConsumeOutcome::Rejected(
                        ConsumeRejection::MissingRefreshToken,
                    )),
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionFailureKind {
    NotLoggedIn,
    MissingRefreshToken,
    RefreshConsumed,
    SessionSuperseded,
    Status,
    Schema,
    Transport,
    LockTimeout,
    StoreIo,
}

impl TransitionFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotLoggedIn => "not_logged_in",
            Self::MissingRefreshToken => "missing_refresh_token",
            Self::RefreshConsumed => "refresh_consumed",
            Self::SessionSuperseded => "session_superseded",
            Self::Status => "status",
            Self::Schema => "schema",
            Self::Transport => "transport",
            Self::LockTimeout => "lock_timeout",
            Self::StoreIo => "store_io",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshTokenState {
    Unavailable,
    Available,
    Consumed,
}

impl From<&RefreshState> for RefreshTokenState {
    fn from(state: &RefreshState) -> Self {
        match state {
            RefreshState::Unavailable => Self::Unavailable,
            RefreshState::Available(_) => Self::Available,
            RefreshState::Consumed => Self::Consumed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RereadOccupant {
    Vacant,
    Session {
        same_revision: bool,
        refresh: RefreshTokenState,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreWriteOutcome {
    NotNeeded,
    Succeeded,
    Superseded,
    Io,
    LockTimedOut,
}

impl StoreWriteOutcome {
    pub fn from_result<T>(result: &Result<T, OAuthStoreFailure>) -> Self {
        match result {
            Ok(_) => Self::Succeeded,
            Err(OAuthStoreFailure::Superseded { .. }) => Self::Superseded,
            Err(OAuthStoreFailure::LockTimedOut { .. }) => Self::LockTimedOut,
            Err(OAuthStoreFailure::Io { .. } | OAuthStoreFailure::InvalidBytes) => Self::Io,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoncePutOutcome {
    NoneOrOk,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredStateDisposition {
    Unchanged,
    OtherKept,
    Consumed,
    AvailableRestored,
    AvailableReplaced,
    Vacant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreConsumeStep {
    SendExchange,
    AlreadyRefreshed,
    Cleared,
    Fail(TransitionFailureKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreConsumeDecision {
    pub stored: StoredStateDisposition,
    pub step: PreConsumeStep,
}

pub fn plan_pre_consume(
    purpose: ConsumePurpose,
    reread: RereadOccupant,
    write_outcome: StoreWriteOutcome,
) -> PreConsumeDecision {
    match write_outcome {
        StoreWriteOutcome::LockTimedOut => {
            return PreConsumeDecision {
                stored: StoredStateDisposition::Unchanged,
                step: PreConsumeStep::Fail(TransitionFailureKind::LockTimeout),
            };
        }
        StoreWriteOutcome::Superseded => {
            return PreConsumeDecision {
                stored: StoredStateDisposition::OtherKept,
                step: PreConsumeStep::Fail(TransitionFailureKind::SessionSuperseded),
            };
        }
        StoreWriteOutcome::Io => {
            return PreConsumeDecision {
                stored: StoredStateDisposition::Unchanged,
                step: PreConsumeStep::Fail(TransitionFailureKind::StoreIo),
            };
        }
        StoreWriteOutcome::NotNeeded | StoreWriteOutcome::Succeeded => {}
    }

    match (purpose, reread) {
        (_, RereadOccupant::Vacant) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::Fail(TransitionFailureKind::NotLoggedIn),
        },
        (
            ConsumePurpose::Refresh,
            RereadOccupant::Session {
                same_revision: false,
                refresh: RefreshTokenState::Available,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::AlreadyRefreshed,
        },
        (
            ConsumePurpose::Refresh,
            RereadOccupant::Session {
                same_revision: _,
                refresh: RefreshTokenState::Consumed,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::Fail(TransitionFailureKind::RefreshConsumed),
        },
        (
            ConsumePurpose::Refresh,
            RereadOccupant::Session {
                same_revision: _,
                refresh: RefreshTokenState::Unavailable,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::Fail(TransitionFailureKind::MissingRefreshToken),
        },
        (
            ConsumePurpose::Refresh,
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Available,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Consumed,
            step: PreConsumeStep::SendExchange,
        },
        (
            ConsumePurpose::Logout { .. },
            RereadOccupant::Session {
                same_revision: false,
                ..
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::OtherKept,
            step: PreConsumeStep::Fail(TransitionFailureKind::SessionSuperseded),
        },
        (
            ConsumePurpose::Logout { force: true },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Unavailable | RefreshTokenState::Consumed,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Vacant,
            step: PreConsumeStep::Cleared,
        },
        (
            ConsumePurpose::Logout { force: false },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Unavailable,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::Fail(TransitionFailureKind::MissingRefreshToken),
        },
        (
            ConsumePurpose::Logout { force: false },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Consumed,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Unchanged,
            step: PreConsumeStep::Fail(TransitionFailureKind::RefreshConsumed),
        },
        (
            ConsumePurpose::Logout { .. },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Available,
            },
        ) => PreConsumeDecision {
            stored: StoredStateDisposition::Consumed,
            step: PreConsumeStep::SendExchange,
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownDisposition {
    Transport,
    Status,
    Schema,
}

impl UnknownDisposition {
    pub fn from_cause(cause: UnknownCause) -> Self {
        match cause {
            UnknownCause::ServerErrorStatus(_) | UnknownCause::UnexpectedStatus(_) => Self::Status,
            UnknownCause::MalformedResponseBody
            | UnknownCause::MissingDpopNonce
            | UnknownCause::InvalidResponseSchema => Self::Schema,
            UnknownCause::TransportFailed
            | UnknownCause::TimeoutAfterSend
            | UnknownCause::CancelledAfterSend
            | UnknownCause::DeadlineAfterSend
            | UnknownCause::ResponseBodyLimitExceeded
            | UnknownCause::UnsupportedEncoding => Self::Transport,
        }
    }

    pub fn failure_kind(self) -> TransitionFailureKind {
        match self {
            Self::Transport => TransitionFailureKind::Transport,
            Self::Status => TransitionFailureKind::Status,
            Self::Schema => TransitionFailureKind::Schema,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeDisposition {
    NotSent,
    Rejected,
    Unknown(UnknownDisposition),
    Accepted,
}

impl ExchangeDisposition {
    pub fn from_exchange<T>(exchange: &RefreshExchange<T>) -> Self {
        match exchange {
            RefreshExchange::NotSent(_) => Self::NotSent,
            RefreshExchange::Rejected(_) => Self::Rejected,
            RefreshExchange::Unknown(failure) => {
                Self::Unknown(UnknownDisposition::from_cause(failure.cause))
            }
            RefreshExchange::Accepted(_) => Self::Accepted,
        }
    }

    pub fn from_report<T>(report: &ExchangeReport<T>) -> Self {
        match report {
            ExchangeReport::NotChallenged(exchange) | ExchangeReport::Retried(exchange) => {
                Self::from_exchange(exchange)
            }
            ExchangeReport::ChallengedAgain(_) => Self::NotSent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefreshPostDecision {
    pub stored: StoredStateDisposition,
    pub failure: Option<TransitionFailureKind>,
}

pub fn plan_refresh_post(
    exchange: ExchangeDisposition,
    write: StoreWriteOutcome,
    nonce_put: NoncePutOutcome,
) -> RefreshPostDecision {
    let write_failure_kind = |outcome: StoreWriteOutcome| match outcome {
        StoreWriteOutcome::Superseded => (
            StoredStateDisposition::OtherKept,
            TransitionFailureKind::SessionSuperseded,
        ),
        StoreWriteOutcome::Io => (
            StoredStateDisposition::Consumed,
            TransitionFailureKind::StoreIo,
        ),
        StoreWriteOutcome::LockTimedOut => (
            StoredStateDisposition::Consumed,
            TransitionFailureKind::LockTimeout,
        ),
        StoreWriteOutcome::NotNeeded | StoreWriteOutcome::Succeeded => (
            StoredStateDisposition::Consumed,
            TransitionFailureKind::StoreIo,
        ),
    };

    match exchange {
        ExchangeDisposition::NotSent => match write {
            StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded => {
                let failure = match nonce_put {
                    NoncePutOutcome::NoneOrOk => TransitionFailureKind::Transport,
                    NoncePutOutcome::Io => TransitionFailureKind::StoreIo,
                };
                RefreshPostDecision {
                    stored: StoredStateDisposition::AvailableRestored,
                    failure: Some(failure),
                }
            }
            other => {
                let (stored, failure) = write_failure_kind(other);
                RefreshPostDecision {
                    stored,
                    failure: Some(failure),
                }
            }
        },
        ExchangeDisposition::Rejected => RefreshPostDecision {
            stored: StoredStateDisposition::Consumed,
            failure: Some(match nonce_put {
                NoncePutOutcome::NoneOrOk => TransitionFailureKind::Status,
                NoncePutOutcome::Io => TransitionFailureKind::StoreIo,
            }),
        },
        ExchangeDisposition::Unknown(kind) => RefreshPostDecision {
            stored: StoredStateDisposition::Consumed,
            failure: Some(match nonce_put {
                NoncePutOutcome::NoneOrOk => kind.failure_kind(),
                NoncePutOutcome::Io => TransitionFailureKind::StoreIo,
            }),
        },
        ExchangeDisposition::Accepted => match write {
            StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded => RefreshPostDecision {
                stored: StoredStateDisposition::AvailableReplaced,
                failure: match nonce_put {
                    NoncePutOutcome::NoneOrOk => None,
                    NoncePutOutcome::Io => Some(TransitionFailureKind::StoreIo),
                },
            },
            other => {
                let (stored, failure) = write_failure_kind(other);
                RefreshPostDecision {
                    stored,
                    failure: Some(failure),
                }
            }
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogoutConfirmBranch {
    NonInteractive,
    Force,
    Confirmed,
    Declined,
    Interrupted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogoutOutcomeKind {
    Succeeded,
    Cancelled,
    Interrupted,
    Failed(TransitionFailureKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogoutPostDecision {
    pub stored: StoredStateDisposition,
    pub outcome: LogoutOutcomeKind,
}

pub fn plan_logout_post(
    exchange: ExchangeDisposition,
    branch: LogoutConfirmBranch,
    restore_write: StoreWriteOutcome,
    clear_write: StoreWriteOutcome,
) -> LogoutPostDecision {
    let apply_clear =
        |fallback_stored: StoredStateDisposition, write: StoreWriteOutcome| match write {
            StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded => LogoutPostDecision {
                stored: StoredStateDisposition::Vacant,
                outcome: LogoutOutcomeKind::Succeeded,
            },
            StoreWriteOutcome::Superseded => LogoutPostDecision {
                stored: StoredStateDisposition::OtherKept,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::SessionSuperseded),
            },
            StoreWriteOutcome::Io => LogoutPostDecision {
                stored: fallback_stored,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::StoreIo),
            },
            StoreWriteOutcome::LockTimedOut => LogoutPostDecision {
                stored: fallback_stored,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::LockTimeout),
            },
        };

    match exchange {
        ExchangeDisposition::Accepted => apply_clear(StoredStateDisposition::Consumed, clear_write),
        ExchangeDisposition::NotSent => match restore_write {
            StoreWriteOutcome::Superseded => LogoutPostDecision {
                stored: StoredStateDisposition::OtherKept,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::SessionSuperseded),
            },
            StoreWriteOutcome::Io => LogoutPostDecision {
                stored: StoredStateDisposition::Consumed,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::StoreIo),
            },
            StoreWriteOutcome::LockTimedOut => LogoutPostDecision {
                stored: StoredStateDisposition::Consumed,
                outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::LockTimeout),
            },
            StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded => match branch {
                LogoutConfirmBranch::Force | LogoutConfirmBranch::Confirmed => {
                    apply_clear(StoredStateDisposition::AvailableRestored, clear_write)
                }
                LogoutConfirmBranch::NonInteractive => LogoutPostDecision {
                    stored: StoredStateDisposition::AvailableRestored,
                    outcome: LogoutOutcomeKind::Failed(TransitionFailureKind::Transport),
                },
                LogoutConfirmBranch::Declined => LogoutPostDecision {
                    stored: StoredStateDisposition::AvailableRestored,
                    outcome: LogoutOutcomeKind::Cancelled,
                },
                LogoutConfirmBranch::Interrupted => LogoutPostDecision {
                    stored: StoredStateDisposition::AvailableRestored,
                    outcome: LogoutOutcomeKind::Interrupted,
                },
            },
        },
        ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_) => {
            let failure_kind = match exchange {
                ExchangeDisposition::Rejected => TransitionFailureKind::Status,
                ExchangeDisposition::Unknown(kind) => kind.failure_kind(),
                ExchangeDisposition::Accepted | ExchangeDisposition::NotSent => {
                    TransitionFailureKind::Transport
                }
            };
            match branch {
                LogoutConfirmBranch::Force | LogoutConfirmBranch::Confirmed => {
                    apply_clear(StoredStateDisposition::Consumed, clear_write)
                }
                LogoutConfirmBranch::NonInteractive => LogoutPostDecision {
                    stored: StoredStateDisposition::Consumed,
                    outcome: LogoutOutcomeKind::Failed(failure_kind),
                },
                LogoutConfirmBranch::Declined => LogoutPostDecision {
                    stored: StoredStateDisposition::Consumed,
                    outcome: LogoutOutcomeKind::Cancelled,
                },
                LogoutConfirmBranch::Interrupted => LogoutPostDecision {
                    stored: StoredStateDisposition::Consumed,
                    outcome: LogoutOutcomeKind::Interrupted,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::StoredSession;
    use neco_atproto_core::Did;

    #[test]
    fn closed_enums() {
        for state in [
            RefreshTokenState::Unavailable,
            RefreshTokenState::Available,
            RefreshTokenState::Consumed,
        ] {
            let label = match state {
                RefreshTokenState::Unavailable => "unavailable",
                RefreshTokenState::Available => "available",
                RefreshTokenState::Consumed => "consumed",
            };
            assert!(!label.is_empty());
        }

        let sample = StoredSession::bearer(
            Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
            crate::http_url::HttpUrl::parse("https://pds.example").unwrap(),
            "access-secret".into(),
            Some("refresh-secret".into()),
        )
        .unwrap();
        for occ in [Occupant::Vacant, Occupant::Session(sample)] {
            match occ {
                Occupant::Vacant => {}
                Occupant::Session(session) => {
                    assert!(session.bearer_refresh_credential().is_some())
                }
            }
        }

        for kind in [
            TransitionFailureKind::NotLoggedIn,
            TransitionFailureKind::MissingRefreshToken,
            TransitionFailureKind::RefreshConsumed,
            TransitionFailureKind::SessionSuperseded,
            TransitionFailureKind::Status,
            TransitionFailureKind::Schema,
            TransitionFailureKind::Transport,
            TransitionFailureKind::LockTimeout,
            TransitionFailureKind::StoreIo,
        ] {
            assert!(!kind.as_str().is_empty());
        }
    }

    #[test]
    fn secret_tokens_unexposed_in_failures() {
        let access = "access-secret-slot-marker";
        let refresh = "refresh-secret-slot-marker";
        let session = StoredSession::bearer(
            Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
            crate::http_url::HttpUrl::parse("https://pds.example").unwrap(),
            access.into(),
            Some(refresh.into()),
        )
        .unwrap();
        let guard = RefreshLockGuard::new(|| {});
        let section = RefreshSection::new(guard);
        let grant = RefreshGrant::new(session, SessionRevision::new(1, 2), section);
        let rendered = format!("{grant:?}");
        assert!(!rendered.contains(access));
        assert!(!rendered.contains(refresh));
    }

    #[test]
    fn single_transition_declaration_exhaustive() {
        let purposes = [
            ConsumePurpose::Refresh,
            ConsumePurpose::Logout { force: false },
            ConsumePurpose::Logout { force: true },
        ];
        let rereads = [
            RereadOccupant::Vacant,
            RereadOccupant::Session {
                same_revision: false,
                refresh: RefreshTokenState::Unavailable,
            },
            RereadOccupant::Session {
                same_revision: false,
                refresh: RefreshTokenState::Available,
            },
            RereadOccupant::Session {
                same_revision: false,
                refresh: RefreshTokenState::Consumed,
            },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Unavailable,
            },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Available,
            },
            RereadOccupant::Session {
                same_revision: true,
                refresh: RefreshTokenState::Consumed,
            },
        ];
        let writes = [
            StoreWriteOutcome::NotNeeded,
            StoreWriteOutcome::Succeeded,
            StoreWriteOutcome::Superseded,
            StoreWriteOutcome::Io,
            StoreWriteOutcome::LockTimedOut,
        ];
        for purpose in purposes {
            for reread in rereads {
                for write in writes {
                    let decision = plan_pre_consume(purpose, reread, write);
                    match write {
                        StoreWriteOutcome::LockTimedOut => {
                            assert_eq!(
                                decision.step,
                                PreConsumeStep::Fail(TransitionFailureKind::LockTimeout)
                            );
                        }
                        StoreWriteOutcome::Superseded => {
                            assert_eq!(
                                decision.step,
                                PreConsumeStep::Fail(TransitionFailureKind::SessionSuperseded)
                            );
                        }
                        StoreWriteOutcome::Io => {
                            assert_eq!(
                                decision.step,
                                PreConsumeStep::Fail(TransitionFailureKind::StoreIo)
                            );
                        }
                        StoreWriteOutcome::NotNeeded | StoreWriteOutcome::Succeeded => {
                            if matches!(reread, RereadOccupant::Vacant) {
                                assert_eq!(
                                    decision.step,
                                    PreConsumeStep::Fail(TransitionFailureKind::NotLoggedIn)
                                );
                            }
                        }
                    }
                }
            }
        }

        let exchanges = [
            ExchangeDisposition::NotSent,
            ExchangeDisposition::Rejected,
            ExchangeDisposition::Unknown(UnknownDisposition::Transport),
            ExchangeDisposition::Unknown(UnknownDisposition::Status),
            ExchangeDisposition::Unknown(UnknownDisposition::Schema),
            ExchangeDisposition::Accepted,
        ];
        let nonce_puts = [NoncePutOutcome::NoneOrOk, NoncePutOutcome::Io];
        for ex in exchanges {
            for w in writes {
                for np in nonce_puts {
                    let post = plan_refresh_post(ex, w, np);
                    match ex {
                        ExchangeDisposition::NotSent => {
                            if matches!(
                                w,
                                StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded
                            ) {
                                assert_eq!(post.stored, StoredStateDisposition::AvailableRestored);
                            }
                        }
                        ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_) => {
                            assert_eq!(post.stored, StoredStateDisposition::Consumed);
                            assert!(post.failure.is_some());
                        }
                        ExchangeDisposition::Accepted => {
                            if matches!(
                                w,
                                StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded
                            ) {
                                assert_eq!(post.stored, StoredStateDisposition::AvailableReplaced);
                                assert_eq!(
                                    post.failure,
                                    match np {
                                        NoncePutOutcome::NoneOrOk => None,
                                        NoncePutOutcome::Io => Some(TransitionFailureKind::StoreIo),
                                    }
                                );
                            }
                        }
                    }
                }
            }
        }

        let branches = [
            LogoutConfirmBranch::NonInteractive,
            LogoutConfirmBranch::Force,
            LogoutConfirmBranch::Confirmed,
            LogoutConfirmBranch::Declined,
            LogoutConfirmBranch::Interrupted,
        ];
        for ex in exchanges {
            for br in branches {
                for rw in writes {
                    for cw in writes {
                        let out = plan_logout_post(ex, br, rw, cw);
                        if matches!(ex, ExchangeDisposition::Accepted)
                            && matches!(
                                cw,
                                StoreWriteOutcome::Succeeded | StoreWriteOutcome::NotNeeded
                            )
                        {
                            assert_eq!(out.stored, StoredStateDisposition::Vacant);
                            assert_eq!(out.outcome, LogoutOutcomeKind::Succeeded);
                        }
                    }
                }
            }
        }
    }
}
